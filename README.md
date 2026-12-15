# AI Cybersecurity Investigation Assistant

Defensive investigation support for SOC analysts: log ingestion and normalisation, explainable
detection rules, Isolation Forest anomaly scoring, incident correlation, RAG over MITRE ATT&CK /
NIST / curated playbooks, evidence-validated investigations (offline analyst or Claude), MITRE
mapping, downloadable reports, a FastAPI backend and a Streamlit dashboard.

Findings are **signals for human review, never confirmed attacks**. The tool takes no response
actions. All bundled log data is **synthetic**.

![Critical incident in the dashboard, synthetic data](docs/screenshots/05-incident-summary.png)

More screenshots and a 10-minute walkthrough are in the [demo guide](docs/DEMO.md).

## Architecture

![Architecture diagram](docs/architecture/architecture.svg)

| Document | Content |
|---|---|
| [PROGRESS.md](docs/PROGRESS.md) | what is done, not done and unverified |
| [DECISIONS.md](docs/DECISIONS.md) | design choices and trade-offs |
| [DATA.md](docs/DATA.md) | data sources, licences, synthetic generation |
| [ML.md](docs/ML.md), [RAG.md](docs/RAG.md) | evaluation methods and results |
| [SECURITY.md](docs/SECURITY.md) | trust boundaries, controls, known limitations |
| [REPOSITORY_AUDIT.md](docs/REPOSITORY_AUDIT.md) | what to commit, reproducibility evidence |
| [RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md) | release status and open decisions |

## Setup

Needs Python 3.12 (the only version tested), about 3 GB of disk space and internet access. Run from the
repository root in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
.\.venv\Scripts\python -m evaluation.scripts.evaluate_ml       # trains models/isolation_forest
.\.venv\Scripts\python scripts\fetch_knowledge.py              # MITRE ATT&CK and NIST PDFs, about 60 MB
.\.venv\Scripts\python scripts\build_knowledge_index.py        # FAISS index in data/index
```

`fetch_knowledge.py` reports a failure for the CISA playbook and exits with code 1. This is expected: the site
refuses automated downloads, and the index builds without it. To include it, save the PDF by hand as
`knowledge_base/raw/cisa-ir-playbooks.pdf`.

The synthetic data is already in the repository. `scripts\generate_synthetic_data.py` regenerates it, and
overwrites the files in `data/samples` and `data/synthetic`.

## Run

```powershell
.\.venv\Scripts\python -m uvicorn app.api.main:create_app --factory --host 127.0.0.1 --port 8000
```

In a second terminal:

```powershell
.\.venv\Scripts\python -m streamlit run app\dashboard\streamlit_app.py --server.address 127.0.0.1
```

Both commands accept connections from this computer only. Keep it that way: the dashboard has no login.

Upload `data/samples/demo_auth_logs.csv` then `data/samples/demo_network_system_events.json` on
the **Ingest logs** page; open the critical `user12` incident, run an investigation, generate a
report. API docs: http://127.0.0.1:8000/docs.

To use Claude: set `CIA_LLM_PROVIDER=anthropic` and run `ant auth login` (or set
`ANTHROPIC_API_KEY`). Failures fall back to the offline analyst and are recorded. See `.env.example`.

## Tests and evaluation

```powershell
.\.venv\Scripts\python -m pytest --cov=app
.\.venv\Scripts\python -m evaluation.scripts.evaluate_rag
.\.venv\Scripts\python -m evaluation.scripts.evaluate_rag_independent
.\.venv\Scripts\python -m evaluation.scripts.evaluate_ingestion
.\.venv\Scripts\python -m evaluation.scripts.evaluate_correlation
.\.venv\Scripts\python -m evaluation.scripts.benchmark
.\.venv\Scripts\python -m evaluation.scripts.evaluate_deployed_model       # saved model on 20 new datasets
.\.venv\Scripts\python -m evaluation.scripts.evaluate_rag_details          # Precision@K, unanswerable questions
.\.venv\Scripts\python -m evaluation.scripts.evaluate_investigations       # about 5 minutes
.\.venv\Scripts\python -m evaluation.scripts.evaluate_robustness           # validator, injection, ambiguous events
.\.venv\Scripts\python -m evaluation.scripts.evaluate_api                  # real local server, about 5 minutes
.\.venv\Scripts\python -m evaluation.scripts.experiment_false_positives   # about 12 minutes
```

Raw results are in `evaluation/results/`. Detection results are on **synthetic data only**.

| Area | Result |
|---|---|
| Tests | 139 passed, 85% line coverage |
| Anomaly detection, bundled data | normal priority: precision 0.76, recall 0.93. All flags: 0.48 and 0.93 (14 malicious windows) |
| Anomaly detection, retrained on 20 other seeds | normal priority: precision 0.78, recall 0.77. All flags: 0.41 and 0.77 |
| Anomaly detection, saved model on 20 new seeds | normal priority: precision 0.84, recall 0.92. All flags: 0.51 and 0.92 |
| Simple rule on the same 20 new seeds (any failure and a new address) | precision 0.94, recall 0.89: **better than the model on this data** |
| Investigations, 190 synthetic attacks | 187 detected, 140 met all four success criteria |
| Retrieval, 26 questions written for this project | Hit@5 1.00 |
| Retrieval, 500 independent MITRE-labelled queries | Hit@5 0.59 |
| Correlation | 9 of 9 curated cases |
| Ingestion | all expected counts match |

## Limitations

- No evaluation on real logs. These metrics say nothing about real-world performance.
- About half of all anomaly flags are false positives. Those that look like a mistyped password from a familiar address
  are marked low priority, which could also cover an attacker using such an address. See [ML.md](docs/ML.md).
- Low-and-slow guessing is usually noticed but not investigated usefully, and forgotten passwords are often rated
  high severity.
- **The Claude integration has never been run against the live API.** It is tested with a fake client only.
- For local, single-user use: no user accounts, TLS or rate limiting. See [SECURITY.md](docs/SECURITY.md).
- With Claude enabled, incident evidence is sent to Anthropic. The default offline mode sends nothing.

## Licence

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.

MITRE ATT&CK content is covered by the ATT&CK Terms of Use instead: © The MITRE Corporation. This work is reproduced and
distributed with the permission of The MITRE Corporation.

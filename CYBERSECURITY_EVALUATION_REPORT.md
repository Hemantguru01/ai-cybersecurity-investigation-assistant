# Cybersecurity evaluation report

AI Cybersecurity Investigation Assistant, evaluated 2026-12-15.

> **Updated after the fixes.** The evaluation found three problems, and a fourth appeared while fixing them. All are
> fixed and retested. The evaluator's scripts are now in `evaluation/scripts/`. Detection, retrieval and investigation
> results did not change. Section 8 shows what was found and what changed.

## Summary

The project is a real, working, well-tested pipeline from raw logs to an evidence-linked investigation report. Its main
limits are that **all log data is synthetic** and that **the Claude integration has never run against the live API**.

| Question | Answer |
|---|---|
| Does it run end to end? | Yes: 139 of 139 tests pass, and 370 investigations and reports completed without failure |
| Best detection figure to quote | Precision 0.84, recall 0.92 on 20 fresh **synthetic** datasets, normal-priority alerts |
| Best retrieval figure to quote | Correct MITRE technique in the top 5 for 59% of 500 independent queries, against 37% for keyword search |
| Biggest ML weakness | A two-condition rule (a failed login from a new address) beats the model on this data |
| Biggest triage weakness | Harmless forgotten passwords are rated "high": 78 of 168 false-positive incidents |
| Security issues found | Dashboard open to the network, API open to other websites, and four inputs causing server errors. **All fixed** |

### How to read the results

- **Independence:** the same AI assistant that helped build this project ran this evaluation. It is a critical
  self-assessment, not a third-party audit.
- **Isolation:** the original evaluation ran in a separate copy without changing the project. The fixes and scripts were
  added afterwards, with the owner's approval.
- **Machine:** Windows 11, Intel Core Ultra 5 125H, 16 GB RAM, Python 3.12.10, CPU only.

| Status | Meaning |
|---|---|
| **R** | Measured, and reproducible with a script in this repository. The rerun matched the stored result. |
| **P** | Measured once by the evaluator, without a script in this repository |
| **J** | A judgement by one evaluator, not a measurement |
| **N/A** | Not available. No figure is claimed. |

No figure in this report is an estimate.

---

## 1. Architecture summary

```
Logs (CSV, JSON, JSONL) -> validation and normalisation -> SQLite
   -> 8 detection rules + Isolation Forest -> correlation into incidents
   -> retrieval (MiniLM + FAISS) -> analyst (offline templates, or Claude) -> evidence validator
   -> report (Markdown, HTML, JSON) -> human review
FastAPI backend (22 endpoints), Streamlit dashboard (6 pages)
```

| Part | Implementation |
|---|---|
| ML model | scikit-learn Isolation Forest, 300 trees, 14 behavioural features per account and hour |
| Comparison models | logistic regression and random forest; evaluated only, not deployed |
| Embeddings | `all-MiniLM-L6-v2`, 384 dimensions |
| Vector store | FAISS `IndexFlatIP`: exact cosine search over local files, not a database server |
| Knowledge base | 713 documents in 2,877 passages: MITRE ATT&CK v20.1, four NIST publications, three project notes |
| Storage | SQLite with parameterised queries |

## 2. Implemented features

| Component | Status |
|---|---|
| Ingestion, normalisation, duplicate handling, rejection reasons | **Implemented** |
| Detection rules with explanations | **Implemented** |
| Anomaly detection with a low-priority mark for likely mistyped passwords | **Implemented** |
| Correlation, severity and incident timeline | **Implemented** |
| Semantic retrieval with citations | **Implemented** |
| MITRE ATT&CK mapping | **Implemented as a lookup table** from rule to technique. It is not learned or inferred. |
| Evidence validator | **Implemented** |
| API, dashboard, reports, human review | **Implemented** |
| Offline analyst | **Implemented, but it is templates.** It is not an AI model, and the app labels it correctly. |
| Claude analyst | **Code only.** Tested with a fake client, never against the live API |
| Log data | **Simulated** by `scripts/generate_synthetic_data.py` |
| Mock LLM | Used only in tests |

## 3. Datasets

| Dataset | Size | Labels by | Used for |
|---|---|---|---|
| `data/synthetic/synthetic_auth_full.csv` (seed 42) | 9,078 events, 4,159 account-hour windows, 101 malicious | generator | ML |
| `data/synthetic/synthetic_network_system.jsonl` | 1,982 events | generator | correlation |
| `data/samples/demo_*` | 4,325 records, 4,319 accepted | generator | ingestion, API, demo |
| Fresh synthetic, seeds 2001 to 2020 | 20 datasets, test periods only: 15,777 windows, 380 malicious | generator | ML |
| Fresh synthetic, seeds 3001 to 3010 | 10 datasets, 108,805 events, 190 attack instances | generator | investigation |
| `evaluation/datasets/rag_eval.jsonl` | 26 queries | project author | retrieval |
| MITRE procedure examples | 500 sampled from 14,081, plus 1,000 more | MITRE | retrieval |

**Main caveat:** the attack days, victims and patterns stay the same for every seed. New seeds change the background
activity and timing, so they are not independent samples of attacks.

## 4. Anomaly detection results

### Bundled test split

778 windows, 14 malicious. Scripts: `evaluate_ml.py`, and `evaluate_deployed_model.py` for accuracy. The split is chronological, 60/20/20.

| Metric | All flagged windows | Normal priority only | Status |
|---|---|---|---|
| Accuracy | 0.981 | 0.994 | R |
| Precision | 0.481 | 0.765 | R |
| Recall | 0.929 | 0.929 | R |
| F1 | 0.634 | 0.839 | R |
| False-positive rate | 1.83% | 0.52% | R |
| ROC-AUC | 0.994 | same scores | R |
| Average precision | 0.783 | same scores | R |
| TP / FP / FN / TN | 13 / 14 / 1 / 750 | 13 / 4 / 1 / 760 | R |

"Normal priority only" counts low-priority windows as not flagged. With 14 positives, recall has a 95% Wilson interval of
0.69 to 0.99, which treats windows as independent.

> **Do not quote accuracy.** Only 1.8% of windows are malicious, so a detector that never raises an alert scores 0.982,
> higher than this model's 0.981. ROC-AUC also looks flattering here. Average precision is the more honest summary.

### Deployed model on 20 fresh datasets (status R)

Script: `evaluate_deployed_model.py`.

The saved model and threshold were not changed. Counts are pooled over seeds 2001 to 2020.

| | Precision | Recall | F1 | FPR | TP / FP / FN |
|---|---|---|---|---|---|
| All flagged windows | 0.511 | 0.918 | 0.657 | 2.17% | 349 / 334 / 31 |
| **Normal priority only** | **0.839** | **0.918** | **0.877** | 0.44% | 349 / 67 / 31 |
| Simple rule: any failure and any new address | 0.944 | 0.895 | 0.919 | 0.13% | 340 / 20 / 40 |

- 95% intervals for normal priority, resampling seeds: precision 0.80 to 0.87, recall 0.91 to 0.93. They ignore the
  fixed attack schedule, so the real uncertainty is larger.
- ROC-AUC averages 0.992 and average precision 0.734.
- By attack: low-and-slow 200 of 200 windows, password spraying 91 of 100, distributed guessing 20 of 20, brute force
  with success 20 of 20, off-hours login **18 of 40**.

**The simple rule scores higher than the model.** In this generator every attacker uses an address the victim never used,
so "new address" nearly gives the answer away: that single feature has a ROC-AUC of 0.958. The data cannot show that
machine learning is needed here.

**Retraining matters.** The project's own experiment retrains the model on each of 20 other seeds. It gives precision
0.778 and recall **0.766** (R, stored result from `evaluation/scripts/experiment_false_positives.py`, not rerun in this
evaluation). The figures above are for the one saved model.

### Comparison on the bundled test split (status R)

| Detector | Precision | Recall | F1 |
|---|---|---|---|
| Isolation Forest, normal priority | 0.765 | 0.929 | 0.839 |
| Project rules only | 0.750 | 0.214 | 0.333 |
| Logistic regression (uses labels) | 0.867 | 0.929 | 0.897 |
| Random forest (uses labels) | 1.000 | 0.714 | 0.833 |

Low-and-slow attacks make up 10 of the 14 malicious windows. They explain most of the gap between model and rules.

### Class imbalance and leakage (status R)

Scripts: `evaluate_deployed_model.py`, and `evaluate_robustness.py` for the demo incidents.

| Check | Result |
|---|---|
| Share of malicious windows | 2.1% train, 3.8% validation, 1.8% test |
| Events shared between splits | 0 |
| Attacks crossing a split boundary | 0 |
| Windows whose features change when later events are removed | 0 of 2,516 and 0 of 3,381 |
| Features with labels removed | identical |
| Incidents on the demo data with labels removed | identical |
| Test windows identical to a training window | 2 of 778, neither malicious |

No technical leakage was found. Two softer problems remain. The same accounts and attack types appear in every split, and
the author wrote the generator, the features and the low-priority rule, so the rule fits patterns the generator creates.

## 5. Retrieval (RAG) results

Precision@K and Recall@K count unique documents, not passages.

| Metric | Author's 26 queries | 500 independent queries | 1,000 further independent queries |
|---|---|---|---|
| Precision@1 | 0.769 | 0.302 | 0.296 |
| Precision@3 | 0.385 | 0.167 | 0.158 |
| Precision@5 | 0.285 (maximum possible 0.323) | 0.118 (maximum possible 0.200) | 0.113 |
| Recall@1 | 0.564 | 0.302 | 0.296 |
| Recall@5 | 0.930 | 0.590 | 0.563 |
| Recall@10 | 0.968 | 0.704 | 0.667 |
| Hit@5 | 1.000 | **0.590** (95% interval 0.55 to 0.63) | 0.563 |
| MRR@10 | 0.842 | 0.424 | 0.409 |
| Keyword baseline, Hit@5 | 0.962 | 0.368 | not measured |
| Status | R | R | R |

- Scripts: `evaluate_rag.py`, `evaluate_rag_independent.py` and `evaluate_rag_details.py`.
- Precision@K is capped because most queries have only one or two correct documents.
- **Quote the independent figure.** The author knew the corpus when writing the 26 queries.
- NIST and playbook retrieval has no independent evaluation.

### Citations, grounding and refusal

| Metric | Result | Method | Status |
|---|---|---|---|
| Citations that resolve to a stored passage | 3,616 of 3,616, text identical | 370 investigations, `evaluate_investigations.py` | R |
| Technique cites its own ATT&CK page | 644 of 644 | same | R |
| Event references that belong to the incident | 21,618 of 21,618 | separate checker reading SQLite directly | R |
| IP addresses and accounts in the text found in the evidence | 1,131 of 1,131 and 3,044 of 3,044 | same | R |
| Dates in the text matching an event date | 1,264 of 1,268 | same | R |
| Relevance of 40 cited passages from the demo | 20 relevant, 11 partly, 9 not | read by the evaluator | **J** |
| Search latency, 300 queries, K = 5 | median 8.8 ms in one run and 28.5 ms in another | in-process, `evaluate_rag_details.py`; varies with machine load | R |
| Groundedness of Claude's answers | **N/A** | live API never called | N/A |
| Refusal when nothing relevant exists | **Not implemented** | see below, `evaluate_rag_details.py` | R |

**What "grounded" means here.** The offline analyst fills templates from stored evidence, so near-perfect grounding is
expected by design. It lists retrieved passages but does not write answers from them. These figures say nothing about how
faithful an LLM would be.

**The four dates** come from incidents whose anomaly window ends at midnight. The summary says events run until 00:00 the
next day, although the last event was earlier. This is a small wording inaccuracy.

**Search never refuses.** All 20 off-topic queries, such as a cookie recipe, returned five passages. So did 6 of 6
unanswerable security questions. Scores are shown, but there is no minimum. A cut-off near 0.35 would have rejected all 20
off-topic queries (highest 0.324) and kept all 26 author queries (lowest 0.480), but it was set on this same data and would
not catch most of the unanswerable security questions.

**Citation quality.** One introduction passage that contains no guidance was cited in 11 of the 12 demo incidents.

## 6. Investigation performance (status R)

Script: `evaluate_investigations.py`.

### Method

The criteria were fixed before the run. Each of 10 fresh datasets contains 19 injected attacks, 190 in total. The deployed
rules, model and index were used with the offline analyst. An attack counts as a success only if all four hold:

1. **Detected:** an incident contains at least one of its malicious events.
2. **Evidence:** one incident contains at least 80% of them.
3. **Classified:** the investigation names the expected ATT&CK technique.
4. **Grounded:** the checker finds no unsupported reference.

### Results

| | Result |
|---|---|
| Detected | 187 of 190 (98.4%) |
| Evidence at 80% or more | 140 of 190 |
| Classified correctly | 160 of 190 (84.2%) |
| **Full success** | **140 of 190 (73.7%)** |
| Reports generated | 370 of 370 |
| Incidents that contain real malicious events | 202 of 370 (54.6%) |

| Attack | Full success | Comment |
|---|---|---|
| Brute force | 30 of 30 | |
| Password spraying | 30 of 30 | |
| Distributed guessing | 30 of 30 | |
| Port scan | 20 of 20 | |
| Brute force with success | 20 of 20 | |
| Multi-stage compromise | 10 of 10 | always rated critical |
| **Low-and-slow guessing** | **0 of 30** | 27 detected, but with only 17% of events on average, low severity and no technique |
| **Off-hours login** | **0 of 20** | login found and classified, but the later logout is not linked, so evidence is 50% |

Classification is partly circular: the same project defines both the attacks and the rule-to-technique table.

### False positives by severity

| Severity | Incidents with malicious events |
|---|---|
| Critical | 10 of 10 |
| High | 109 of 187 (58%) |
| Medium | 31 of 54 |
| Low | 52 of 119 |

The 168 false positives were mainly forgotten passwords (79, of which 78 were rated **high**) and approved admin changes (55).
A user who fails six times and then logs in **from their usual address** gets the same "high" rating as someone who does
it from a new address. The investigation text does offer the harmless explanation.

### Unknown and ambiguous events

Script: `evaluate_robustness.py`.

| Case | Behaviour |
|---|---|
| Two mistyped passwords from a familiar address | anomaly marked low priority, no incident |
| Four failures from a new address, one below the rule limit | low-severity incident from the model |
| Six logins with no recorded outcome | accepted, no alert |
| Unknown system event type | accepted, no alert, **and no notice to the analyst** |
| Daytime login from a new address | no alert |
| Brand-new account | not scored, because it has too little history |

### Correlation (status R)

`evaluation/scripts/evaluate_correlation.py`: 9 of 9 curated cases correct, and 15 of 15 alerting attack instances kept in
a single incident.

## 7. Tests, coverage and performance

| Metric | Value | Status |
|---|---|---|
| Automated tests | 139 passed, 0 failed (104 unit, 34 integration, 1 end to end) | R, `pytest --cov=app` |
| Statement coverage | 85% of 3,430 statements | R |
| Statement and branch coverage combined | 82%, measured before the fixes | R, add `--cov-branch` |
| Weakest coverage | knowledge builder 0%, dashboard entry file 0%, incidents page 11% | R |
| Ingestion accuracy | all 8 checks pass on the demo file with deliberately broken rows | R, `evaluate_ingestion.py` |

Coverage shows which lines ran, not that behaviour is correct.

### Speed

| Metric | Value | Status |
|---|---|---|
| Ingestion, in-process, files over 700 records | 10,000 to 16,000 records per second | R, `evaluate_ingestion.py` |
| Ingestion over HTTP | 4,400 to 5,800 records per second | R, `evaluate_api.py` |
| Full analysis of 4,319 events, in-process | 3.7 to 3.8 s, about 1,150 events per second | R, `benchmark.py` |
| Full analysis of 72,696 events, over HTTP | 157 s, about 460 events per second (128 s in an earlier run) | R, `evaluate_api.py` |
| Knowledge index first load | 9 to 10 s | R, `benchmark.py` |
| Server memory | 192 MB idle, 594 MB with the index loaded, 643 MB peak | P |

Every upload re-analyses the whole event store, so each one takes longer as data grows.

| Request over HTTP | Median | 95th percentile |
|---|---|---|
| List incidents | 10.7 ms | 13.3 ms |
| Incident detail | 30.7 ms | 47.9 ms |
| Knowledge search | 27.5 ms | 42.4 ms |
| Investigate (offline analyst) | 140 ms | 267 ms |
| Generate report | 45.0 ms | 53.7 ms |

Script: `evaluate_api.py`, with 100 requests each, or 50 for the last two. Timings vary with machine load: an earlier run
gave an investigation median of 203 ms. Claude's latency is N/A.

### Reliability (status R)

- 700 sequential requests and 400 requests from 10 parallel clients all returned success. Under parallel load the 95th
  percentile rose to 0.8 s and the slowest request took 1.4 s. An earlier run was slower, at 1.8 s and 6.4 s.
- All 28 malformed uploads and bad requests are now handled without a server error. Before the fixes, four caused an
  HTTP 500: JSON nested 100,000 levels deep, invalid Unicode in a username or in a review note, and a huge `offset`.

## 8. Security findings

No destructive or external testing was done. Everything ran on this machine against local copies.

| # | Severity when found | Finding | Status now |
|---|---|---|---|
| 1 | **Medium to high** | The dashboard command in the README made Streamlit listen on all network interfaces with no login. Access from another machine was not tested. | **Fixed.** It listens on 127.0.0.1 only, confirmed on the running app. |
| 2 | **Medium** | Without an API key, the API accepted a POST with a foreign `Origin` and a request with a foreign `Host`, so a malicious web page could probably send it data | **Fixed.** Both are refused. A post from another site, tried in Microsoft Edge, changed nothing. |
| 3 | **Low** | Four inputs caused a server error (section 7) | **Fixed**, with tests |
| 4 | **Low** | No rate limit: 200 wrong keys in a row were simply refused. `/docs` stays public when a key is set. | Open, documented |
| 5 | **Design limit** | The prompt-injection filter caught 12 of 12 known phrasings but **0 of 12** rewordings, translations or encodings, and wrongly flagged 2 of 12 harmless messages | Open, documented |
| 6 | **Design limit** | The validator checks references, not meaning (below) | Open, documented |

The API key is still off by default. Other programs on the same computer can use the API unless you set one.

### What held up

| Check | Result |
|---|---|
| API key enforcement | 21 of 21 protected endpoints refuse a missing or wrong key |
| API key exposure | not found in the log or the status response |
| Script, image and link text in usernames | rendered harmless in all 6 report tests |
| SQL text in filters | treated as plain text |
| Path in an uploaded file name | removed |
| Injection text placed in a log | severity unchanged, the event is flagged, and it cannot close its data block in the prompt |
| Known dependency vulnerabilities | none, by `pip-audit` on the evaluation date |
| Secrets in the staged files | none found |

### Evidence validator

Faults were inserted into 12 valid investigations, one at a time.

| Fault | Caught |
|---|---|
| 13 types of invented or unsafe content: event IDs, citations, techniques, IP addresses, times, commands, "confirmed attack" claims and similar | 156 of 156 |
| Irrelevant technique attached to a real event | **0 of 12** |
| Account name that is not in the evidence | **0 of 12** |
| Wrong count | **0 of 12** |
| Certainty expressed in other words | **0 of 12** |

The four gaps matter little with the offline analyst, but they would matter with a live LLM.

**Prompt-injection resistance of Claude:** N/A, never tested.

## 9. Limitations

1. No real logs have been used. Nothing here predicts real-world performance.
2. The Claude integration is unverified, so its answer quality, faithfulness, cost and latency are unknown.
3. Attacks are few, fixed and written by the project's author.
4. A simple rule beats the ML model on this data.
5. Low-and-slow attacks are spotted but not investigated usefully.
6. Forgotten passwords create many high-severity false alarms.
7. Retrieval finds the correct technique in the top 5 only 59% of the time and never declines to answer.
8. It is a local, single-user tool with no accounts, TLS or rate limiting.
9. Only Windows 11 with Python 3.12 was tested.

## 10. Five strongest verified achievements

1. **A complete working pipeline.** Ingestion, detection, correlation, retrieval, reporting and human review all work, with
   139 passing tests and 85% statement coverage.
2. **Traceable investigations.** All 21,618 event references and 3,616 citations in 370 investigations were valid when
   checked independently.
3. **A validator that removes fabricated references.** It caught all 156 inserted faults across 13 types.
4. **Fewer false alarms with no loss of recall on standard synthetic data.** The low-priority rule removed 80% of false
   positives on 20 fresh datasets (334 to 67), with the same 349 detections. In the project's earlier stress test, where
   attackers use the victim's own address, it lost 4 of 225 detections.
5. **Retrieval tested on questions the author did not write.** Hit@5 is 0.59 on 500 MITRE-labelled queries, against 0.37
   for a keyword baseline.

## 11. Resume-ready bullet points

Each bullet is supported above. Keep the word "synthetic", because leaving it out would mislead a reader.

- Built an end-to-end security investigation assistant in Python (FastAPI, Streamlit, scikit-learn, FAISS) that turns raw
  logs into correlated incidents and evidence-linked reports, with 139 automated tests and 85% code coverage.
- Developed an Isolation Forest anomaly detector with 14 behavioural features and time-based validation, reaching 0.84
  precision and 0.92 recall across 20 synthetic datasets, and cut false positives by 80% with a triage rule.
- Implemented semantic search over 713 MITRE ATT&CK and NIST documents using sentence-transformers and FAISS, achieving 59%
  Hit@5 on 500 independent MITRE-labelled queries versus 37% for a keyword baseline.
- Designed an evidence validator that checks every event, citation and ATT&CK reference against stored data, catching all
  156 faults injected across 13 categories.

### Claims to avoid

| Claim | Why |
|---|---|
| "98% accuracy" or "0.99 AUC" | never raising an alert also gives 98% |
| "100% retrieval accuracy" | true only for the author's own 26 queries |
| "Uses Claude to investigate incidents" | say "supports an optional Claude integration, not yet tested live" |
| "Detects real attacks" or "production-ready" | only synthetic data, and the tool is local and single-user |
| "Machine learning outperformed rules" | a simple rule does better on this data |

### Interview preparation

Expect to be asked why you used ML if a simple rule scores higher. An honest answer is that the synthetic data makes new
addresses too revealing, you measured this yourself, and the next step is validation on real data such as the LANL
authentication dataset.

## Reproducing the results

Status R results, from the project folder. **These scripts overwrite files in `evaluation/results/`**, so run them in a copy.

```powershell
.\.venv\Scripts\python -m pytest --cov=app
.\.venv\Scripts\python -m evaluation.scripts.evaluate_ml
.\.venv\Scripts\python -m evaluation.scripts.evaluate_rag
.\.venv\Scripts\python -m evaluation.scripts.evaluate_rag_independent
.\.venv\Scripts\python -m evaluation.scripts.evaluate_ingestion
.\.venv\Scripts\python -m evaluation.scripts.evaluate_correlation
.\.venv\Scripts\python -m evaluation.scripts.benchmark
.\.venv\Scripts\python -m evaluation.scripts.evaluate_deployed_model
.\.venv\Scripts\python -m evaluation.scripts.evaluate_rag_details
.\.venv\Scripts\python -m evaluation.scripts.evaluate_investigations
.\.venv\Scripts\python -m evaluation.scripts.evaluate_robustness
.\.venv\Scripts\python -m evaluation.scripts.evaluate_api
```

The memory figures (P), the 40 citation relevance judgements (J) and the dependency and secret scans were done by hand and
have no script here.

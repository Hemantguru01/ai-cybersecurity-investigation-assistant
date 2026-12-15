# Decisions

| # | Decision | Why | Cost or trade-off |
|---|---|---|---|
| 1 | Synthetic log data | No public dataset fitted without a 7 GB download behind a form, or without labels ([DATA.md](DATA.md)) | No evidence about real-world performance |
| 2 | Rules in YAML, with thresholds copied into each alert | An analyst can see exactly why an alert fired | Thresholds need tuning per site |
| 3 | Isolation Forest on account-hour windows | Needs no attack labels and catches slow guessing that rules miss | Lower precision than supervised models |
| 4 | Chronological split, threshold tuned on validation | Avoids training on the future | Few positives in the test split |
| 5 | Correlate only on a shared entity **and** closeness in time | Time alone would merge unrelated activity | Chains that switch account and address stay separate |
| 6 | ML-only incidents need a stricter score (99.5th percentile of training) | Nothing else supports them | Weak anomalies appear only in the anomaly list |
| 7 | `all-MiniLM-L6-v2` with exact FAISS search | Small, runs on CPU, exact at this size | Independent Hit@5 is about 0.6 ([RAG.md](RAG.md)) |
| 8 | No LangChain | One prompt and one index do not need a framework | Less off-the-shelf tooling |
| 9 | Transparent custom metrics instead of RAGAS | RAGAS faithfulness needs an LLM judge, and no credentials were available | Answer faithfulness is unmeasured |
| 10 | Offline analyst by default, Claude optional | Works without a key or sending data out, and serves as the fallback | Templated wording |
| 11 | Validate every investigation, whoever produced it | Models can invent identifiers | Checks references, not reasoning |
| 12 | SQLite, FastAPI and Streamlit | Simple local setup, with the UI separate from the API | Single machine, not multi-user |
| 13 | No automated response actions | Safety requirement | The analyst acts elsewhere |
| 14 | Pin ATT&CK to v20.1 | `enterprise-attack.json` changes with each release and would change results | Must be bumped deliberately |
| 15 | Do not bypass CISA's download block | Respect the site's controls | Manual step if the playbooks are wanted |
| 16 | Mark likely mistyped passwords as low priority instead of hiding them | Cuts normal-priority false positives by about 80% on synthetic data and keeps every window visible ([ML.md](ML.md)). Approved by the project owner | Activity from a familiar address can be marked low priority by mistake |
| 17 | Do not commit the model or index | Both rebuild from documented commands, and one is a pickle | Setup takes a few more minutes |

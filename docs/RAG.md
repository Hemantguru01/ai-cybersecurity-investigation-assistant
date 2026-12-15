# Retrieval (RAG): method and results

## Method

- **Corpus:** 713 documents in 2,877 chunks: MITRE ATT&CK v20.1 techniques, four NIST publications and
  three project-authored notes. See [DATA.md](DATA.md).
- **Chunks:** about 900 characters with 150 overlap, split on sentences. Each keeps its title, URL and page.
- **Index:** `all-MiniLM-L6-v2` embeddings in an exact FAISS inner-product index.
- **Baseline:** a hashed bag-of-words retriever over the same chunks.

There are two evaluations. The second matters more, because this project wrote neither its questions nor its labels.

## 1. Author-written questions

26 analyst-style questions with document-level labels, written by the author of this project.
Source: `evaluation/results/rag_evaluation.json`.

| | Hit@1 | Hit@3 | Hit@5 | Recall@5 | MRR@10 |
|---|---|---|---|---|---|
| Deployed retriever | 0.769 | 0.846 | 1.000 | 0.930 | 0.842 |
| Lexical baseline | 0.692 | 0.885 | 0.962 | 0.801 | 0.789 |

Every returned citation resolved to a stored chunk with a title and URL. On this set the lexical
baseline is close, and ahead at Hit@3. The set is small and its author knew the corpus, so these figures are
optimistic.

## 2. Independent questions

Queries are ATT&CK *procedure examples*: sentences in which MITRE describes how a group or tool used a
technique. MITRE also assigned the labels. This text is not in the index, and no sampled query appears
verbatim in it. Source: `evaluation/results/rag_independent_evaluation.json` (seed 2026).

| 500 queries per set | Hit@1 | Hit@5 | Hit@10 | MRR@10 | Hit@5, same family |
|---|---|---|---|---|---|
| All techniques, deployed | 0.302 | **0.590** | 0.704 | 0.424 | 0.674 |
| All techniques, lexical | 0.218 | 0.368 | 0.444 | 0.284 | 0.442 |
| Techniques this project maps to, deployed | 0.376 | **0.622** | 0.720 | 0.480 | 0.716 |
| Techniques this project maps to, lexical | 0.116 | 0.250 | 0.330 | 0.177 | 0.350 |

"Same family" also accepts the parent technique or a sibling sub-technique. Leaving out queries that
contain the technique's name lowers Hit@5 from 0.590 to 0.551.

**Finding:** independent Hit@5 is about 0.6, far below the 1.0 on the author's own questions. Dense retrieval
clearly beats the lexical baseline. ATT&CK mappings in investigations do not depend on this search: they
come from `config/mitre_mapping.yaml`, and the matching ATT&CK page is fetched by ID.

## 3. Questions with no answer

Search has no minimum score, so it always returns passages: 20 of 20 off-topic questions and 6 of 6 unanswerable security
questions got five results. Off-topic questions scored at most 0.32, against at least 0.48 for the author's questions.
Source: `evaluation/results/rag_details_evaluation.json`, which also has Precision@K and a second sample of 1,000
independent questions (Hit@5 0.563).

## Limitations

- The independent set covers ATT&CK only. NIST and playbook retrieval has no independent evaluation.
- Its queries are threat-report sentences, not analyst questions, and one label per query is strict.
- Answer quality and faithfulness of Claude's text are **not measured**, because the live API was never
  called. RAGAS was not used: its faithfulness metrics need an LLM judge.
- The corpus lacks the CISA playbooks and public incident reports.

## Reproduce

```powershell
.\.venv\Scripts\python scripts\fetch_knowledge.py
.\.venv\Scripts\python scripts\build_knowledge_index.py
.\.venv\Scripts\python -m evaluation.scripts.evaluate_rag
.\.venv\Scripts\python -m evaluation.scripts.evaluate_rag_independent
```

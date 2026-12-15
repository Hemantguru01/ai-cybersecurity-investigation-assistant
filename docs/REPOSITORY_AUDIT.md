# Repository audit

Performed 2026-12-15 on Windows 11 with Python 3.12.10.

## Commit

Everything not matched by `.gitignore`: 148 files, about 3.8 MB in total.

| Path | Note |
|---|---|
| `app/`, `config/`, `scripts/`, `tests/`, `evaluation/` | source, datasets and measured results |
| `data/samples/`, `data/synthetic/` | synthetic, labelled |
| `knowledge_base/sources.yaml`, `curated/`, `attack_catalog.json` | the catalog carries MITRE's notice |
| `models/isolation_forest/metadata.json` | model version, parameters and training-data hash |
| `docs/screenshots/` | 10 images of the synthetic demo, 1.3 MB |
| `LICENSE`, `NOTICE` | Apache 2.0, and attribution including MITRE |
| `docs/`, `README.md`, `requirements.txt`, `pytest.ini`, `.gitignore`, `.gitattributes`, `.env.example`, `.streamlit/config.toml` | |

## Do not commit (already ignored)

| Path | Why |
|---|---|
| `.env`, `.streamlit/secrets.toml` | secrets |
| `data/runtime/`, `*.sqlite3*`, `*.log` | may hold real logs and investigations |
| `models/**/*.joblib` | pickle, rebuilt by `evaluate_ml` |
| `data/index/` | rebuilt by `build_knowledge_index.py` |
| `knowledge_base/raw/` | 60 MB of third-party downloads |
| `docs/MASTER_INSTRUCTIONS.md`, `docs/ORIGINAL_SPECIFICATION.txt` | project briefs, kept locally |
| `.venv/`, caches, `.coverage`, `htmlcov/` | local files |

## Reproducibility

The commit set was cloned into an empty folder with a new virtual environment, a fresh package download and an empty
model cache. The README commands were then followed.

| Check | Result |
|---|---|
| Install | succeeded, no broken requirements |
| Regenerate synthetic data | byte-identical to the committed files |
| Train the model | metrics identical |
| Download sources and build the index | 713 documents and 2,877 chunks, the same as the original |
| ML, RAG (both), ingestion and correlation evaluations | all metrics identical, ignoring timings and dates |
| Tests | 130 passed. Five tests were added afterwards; the project then passed 135 |
| Start the API and dashboard | both started; demo upload, investigation and all three report formats worked |

**Release candidate check.** After the low-priority rule was added, the commit set was cloned again. The requirements had
not changed, so the packages and downloads of the first clean copy were reused. The model and index were rebuilt with
identical ML results and index counts, the 135 tests of that version passed, and the full demo ran in Microsoft Edge: both uploads,
investigation, report and knowledge search. Each downloaded report matched the API's copy. Three display defects found in
this run were fixed and the demo was repeated.

The false-positive experiment and speed benchmark were run only in the project folder. Benchmark timings depend on the
machine and its load. Evaluation scripts rewrite their result files with new timings
and dates, so git shows changes after a rerun even when the metrics match.

**After the evaluation fixes** the project passed 139 tests, and the demo ran again in Microsoft Edge using
other ports, with the dashboard address taken from `.streamlit/config.toml`. A fresh clone was not repeated.

## Code and dependency checks

| Check | Result |
|---|---|
| Secret patterns, private keys and personal paths in the commit set | none found |
| Shell, `eval`, `exec` or unsafe YAML use in the code | none found |
| SQL | parameterised |
| Debug statements and TODO markers in `app/` | none found |
| `pip-audit` on `requirements.txt` | no known vulnerabilities on the audit date |
| Dependencies | each one is used. `uvicorn`, `python-multipart` and `pytest-cov` are used indirectly |

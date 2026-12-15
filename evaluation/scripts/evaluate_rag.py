"""Evaluate knowledge retrieval on a curated query set.

Relevance labels (evaluation/datasets/rag_eval.jsonl) were written by the project author
at DOCUMENT level: a retrieved chunk is relevant if its doc_id is in the query's
`relevant` list. The labels are a small hand-made set (26 queries), not a public
benchmark, so results indicate retrieval quality on this corpus only.

Metrics (computed over unique documents in rank order):
  hit@K       - fraction of queries with >=1 relevant document in the top K
  recall@K    - mean fraction of a query's relevant documents found in the top K
  MRR@10      - mean reciprocal rank of the first relevant document
  citation integrity - every returned citation resolves to a stored chunk with title and URL

Two retrievers are compared on the same chunks:
  - the deployed index: sentence-transformers all-MiniLM-L6-v2 + FAISS (data/index)
  - a lexical baseline: HashingEmbedder over the same chunks (built in memory)

Usage: python -m evaluation.scripts.evaluate_rag
"""

from __future__ import annotations

import json
import platform
import statistics
import time

from app.core.config import PROJECT_ROOT
from app.rag.documents import Chunk
from app.rag.embeddings import HashingEmbedder, SentenceTransformerEmbedder
from app.rag.index import KnowledgeIndex

DATASET = PROJECT_ROOT / "evaluation" / "datasets" / "rag_eval.jsonl"
OUT = PROJECT_ROOT / "evaluation" / "results"
KS = (1, 3, 5, 10)
FETCH = 40  # chunks fetched per query before collapsing to unique documents


def unique_docs(results: list[dict]) -> list[str]:
    seen: list[str] = []
    for r in results:
        if r["doc_id"] not in seen:
            seen.append(r["doc_id"])
    return seen


def evaluate(index: KnowledgeIndex, queries: list[dict]) -> dict:
    per_query, latencies = [], []
    integrity_ok = integrity_total = 0
    for q in queries:
        t = time.perf_counter()
        res = index.search(q["query"], k=FETCH)
        latencies.append((time.perf_counter() - t) * 1000)
        for r in res:
            integrity_total += 1
            c = index.get_chunk(r["citation_id"])
            integrity_ok += bool(c and c["title"] and c["url"] and c["text"] == r["text"])
        docs = unique_docs(res)
        rel = set(q["relevant"])
        first = next((i + 1 for i, d in enumerate(docs[:10]) if d in rel), None)
        per_query.append({
            "qid": q["qid"], "query": q["query"], "relevant": q["relevant"], "top5_docs": docs[:5],
            "first_relevant_rank": first,
            **{f"hit@{k}": int(any(d in rel for d in docs[:k])) for k in KS},
            **{f"recall@{k}": round(len(rel & set(docs[:k])) / len(rel), 4) for k in KS},
        })
    n = len(per_query)
    summary = {f"hit@{k}": round(sum(p[f"hit@{k}"] for p in per_query) / n, 4) for k in KS}
    summary.update({f"recall@{k}": round(sum(p[f"recall@{k}"] for p in per_query) / n, 4) for k in KS})
    summary["mrr@10"] = round(sum(1 / p["first_relevant_rank"] for p in per_query if p["first_relevant_rank"]) / n, 4)
    summary["citation_integrity"] = round(integrity_ok / integrity_total, 4) if integrity_total else None
    summary["query_latency_ms_median"] = round(statistics.median(latencies), 2)
    summary["query_latency_ms_p95"] = round(sorted(latencies)[int(0.95 * (n - 1))], 2)
    return {"summary": summary, "per_query": per_query,
            "misses_at_5": [p["qid"] for p in per_query if not p["hit@5"]]}


def main() -> None:
    queries = [json.loads(line) for line in DATASET.read_text(encoding="utf-8").splitlines() if line.strip()]
    d = PROJECT_ROOT / "data" / "index"
    if not KnowledgeIndex.exists(d):
        raise SystemExit("Knowledge index not built. Run scripts/fetch_knowledge.py and "
                         "scripts/build_knowledge_index.py first.")
    t = time.perf_counter()
    idx = KnowledgeIndex.load(d)
    model_name = idx.manifest["embedder"].split(":", 1)[1]
    idx.embedder = SentenceTransformerEmbedder(model_name)
    load_s = time.perf_counter() - t
    # check every labelled document actually exists in the index
    doc_ids = {c["doc_id"] for c in idx.chunks}
    missing = sorted({r for q in queries for r in q["relevant"]} - doc_ids)
    if missing:
        raise SystemExit(f"Labelled documents missing from index: {missing}")

    dense = evaluate(idx, queries)

    chunks = [Chunk(**{k: c[k] for k in ("chunk_id", "doc_id", "source_id", "source_type", "title", "url",
                                         "publisher", "section", "page", "text", "metadata")}) for c in idx.chunks]
    t = time.perf_counter()
    lex = KnowledgeIndex.build(chunks, HashingEmbedder())
    lex_build = time.perf_counter() - t
    lexical = evaluate(lex, queries)

    result = {
        "dataset": str(DATASET.relative_to(PROJECT_ROOT)).replace("\\", "/"),
        "queries": len(queries),
        "labels": "document-level relevance written by the project author (small curated set, not a benchmark)",
        "index": {k: idx.manifest[k] for k in ("embedder", "dim", "chunks", "documents", "chunks_per_source",
                                               "built_at", "injection_suspected_chunks")},
        "index_load_seconds": round(load_s, 2),
        "dense_sentence_transformers": dense,
        "lexical_hashing_baseline": {**lexical, "build_seconds": round(lex_build, 2)},
        "environment": {"python": platform.python_version(), "platform": platform.platform(),
                        "processor": platform.processor()},
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "rag_evaluation.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({"dense": dense["summary"], "dense_misses_at_5": dense["misses_at_5"],
                      "lexical": lexical["summary"], "lexical_misses_at_5": lexical["misses_at_5"]}, indent=2))


if __name__ == "__main__":
    main()

"""Retrieval details the two main RAG evaluations do not report: Precision@K, a second independent sample,
behaviour on questions the knowledge base cannot answer, and search latency.

Precision@K and Recall@K count unique documents. Search has no minimum score, so it never refuses: the
unanswerable part records that, with the scores an analyst would see.

Usage: python -m evaluation.scripts.evaluate_rag_details
"""

from __future__ import annotations

import json
import random
import statistics
import time

import numpy as np

from app.core.config import PROJECT_ROOT
from app.rag.embeddings import SentenceTransformerEmbedder
from app.rag.index import KnowledgeIndex
from evaluation.scripts.evaluate_rag import DATASET, unique_docs
from evaluation.scripts.evaluate_rag_independent import FETCH, SAMPLE, SEED, load_queries

OUT = PROJECT_ROOT / "evaluation" / "results" / "rag_details_evaluation.json"
KS = (1, 3, 5, 10)
SECOND_SAMPLE, SECOND_SEED = 1000, 99
OFF_TOPIC = [
    "best recipe for chocolate chip cookies", "who won the 1998 football world cup", "how to prune apple trees in winter",
    "capital city of Australia", "symptoms of vitamin D deficiency", "how do I fix a leaking kitchen tap",
    "plot summary of Romeo and Juliet", "cheap flights from London to Rome", "how to calculate compound interest",
    "what is the tallest mountain in Africa", "train a puppy to sit", "convert fahrenheit to celsius",
    "guitar chords for beginners", "how does photosynthesis work", "stretching exercises for lower back pain",
    "history of the Roman empire", "how to knit a scarf", "weather forecast for tomorrow", "boiling point of ethanol",
    "asdf qwer zxcv uiop"]
UNANSWERABLE = [
    "what is the CVSS score of CVE-2025-99999", "which EDR vendor should we buy", "what was the password used by user12",
    "what is our company's data retention period", "who approved change ticket 48213",
    "how many employees does our SOC have"]


def evaluate(index: KnowledgeIndex, items: list[tuple[str, set[str]]]) -> dict:
    precision, recall, hit = ({k: [] for k in KS} for _ in range(3))
    rr, top = [], []
    for query, relevant in items:
        results = index.search(query, k=FETCH)
        top.append(results[0]["score"])
        docs = unique_docs(results)[:10]
        for k in KS:
            n = len(set(docs[:k]) & relevant)
            precision[k].append(n / k)
            recall[k].append(n / len(relevant))
            hit[k].append(n > 0)
        rr.append(next((1 / (i + 1) for i, d in enumerate(docs) if d in relevant), 0.0))
    h = np.array(hit[5], float)
    boot = h[np.random.default_rng(0).integers(0, len(h), (2000, len(h)))].mean(axis=1)
    return {"queries": len(items),
            **{f"{n}@{k}": round(float(np.mean(d[k])), 4)
               for n, d in (("precision", precision), ("recall", recall), ("hit", hit)) for k in KS},
            "mrr@10": round(float(np.mean(rr)), 4),
            "hit@5_ci95_bootstrap": [round(float(np.quantile(boot, q)), 3) for q in (0.025, 0.975)],
            "max_possible_precision@5": round(float(np.mean([min(len(r), 5) / 5 for _, r in items])), 4),
            "top_score_min_median": [round(min(top), 3), round(statistics.median(top), 3)]}


def main() -> None:
    index = KnowledgeIndex.load(PROJECT_ROOT / "data" / "index")
    index.embedder = SentenceTransformerEmbedder(index.manifest["embedder"].split(":", 1)[1])
    author = [json.loads(x) for x in DATASET.read_text(encoding="utf-8").splitlines() if x.strip()]
    pool = load_queries()
    first = random.Random(SEED).sample(pool, SAMPLE)  # same sample as evaluate_rag_independent "all_techniques"
    used = {q["id"] for q in first}
    second = random.Random(SECOND_SEED).sample([q for q in pool if q["id"] not in used], SECOND_SAMPLE)

    def labelled(qs: list[dict]) -> list[tuple[str, set[str]]]:
        return [(q["query"], {f"attack-{q['technique']}"}) for q in qs]

    latency = []
    for q in first[:310]:
        t = time.perf_counter()
        index.search(q["query"], k=5)
        latency.append((time.perf_counter() - t) * 1000)
    latency = latency[10:]  # warm-up
    result = {
        "author_queries": evaluate(index, [(q["query"], set(q["relevant"])) for q in author]),
        "independent_500": evaluate(index, labelled(first)),
        "independent_second_sample": evaluate(index, labelled(second)),
        "no_answer_available": {
            name: {"queries": len(qs), "returned_5_passages": sum(len(index.search(q, k=5)) == 5 for q in qs),
                   "top_scores": [round(index.search(q, k=1)[0]["score"], 3) for q in qs]}
            for name, qs in (("off_topic", OFF_TOPIC), ("unanswerable_security_question", UNANSWERABLE))},
        "latency_ms_300_queries_k5": {"median": round(statistics.median(latency), 2),
                                      "p95": round(float(np.quantile(latency, 0.95)), 2)},
    }
    OUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

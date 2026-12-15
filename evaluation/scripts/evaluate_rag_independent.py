"""Independent retrieval evaluation: queries and labels written by MITRE, not by this project.

Queries are ATT&CK "procedure examples" (STIX `uses` relationships): sentences in which MITRE
analysts describe how a group, campaign or tool used a technique. The label is the technique the
relationship points to. This text is NOT part of the knowledge index, which holds only technique
descriptions, and the script checks that no query appears verbatim in an indexed chunk.

Two seeded samples are used:
  * all_techniques - random procedure examples over the whole Enterprise matrix
  * project_scope  - only techniques this project's rules map to, with their sub-techniques

Scoring searches the full deployed index (NIST and curated documents compete too):
  hit@K         - the labelled technique is among the top K unique documents
  hit@K_family  - the labelled technique, its parent or a sibling sub-technique is

Limits: this covers ATT&CK retrieval only, not NIST or playbook questions. One label per query is
strict because several techniques can fit one sentence. Queries are threat-report sentences, not
analyst questions.

Query text belongs to MITRE, so results store relationship IDs rather than the sentences.
Usage: python -m evaluation.scripts.evaluate_rag_independent
"""

from __future__ import annotations

import json
import random
import re

from app.core.config import PROJECT_ROOT, load_yaml_config
from app.rag.builder import load_sources, raw_path
from app.rag.documents import Chunk
from app.rag.embeddings import HashingEmbedder, SentenceTransformerEmbedder
from app.rag.index import KnowledgeIndex
from evaluation.scripts.evaluate_rag import unique_docs

SEED, SAMPLE, MIN_CHARS, FETCH = 2026, 500, 60, 60
KS = (1, 3, 5, 10)


def clean(text: str) -> str:
    text = re.sub(r"\(Citation: [^)]*\)", "", text)
    text = re.sub(r"\[([^\]]+)\]\(https?://[^)]*\)", r"\1", text)
    return " ".join(text.split())


def load_queries() -> list[dict]:
    kb = PROJECT_ROOT / "knowledge_base"
    src = next(s for s in load_sources(kb) if s["format"] == "stix")
    path = raw_path(kb, src)
    if not path.exists():
        raise SystemExit("ATT&CK bundle missing. Run scripts/fetch_knowledge.py first.")
    objects = json.loads(path.read_text(encoding="utf-8"))["objects"]
    techniques = {}
    for o in objects:
        if o["type"] == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            ext = next((r for r in o["external_references"] if r["source_name"] == "mitre-attack"), None)
            if ext:
                techniques[o["id"]] = (ext["external_id"], o["name"])
    out, seen = [], set()
    for o in sorted(objects, key=lambda x: x["id"]):
        if o["type"] != "relationship" or o.get("relationship_type") != "uses" or o.get("revoked"):
            continue
        if o["target_ref"] not in techniques:
            continue
        text = clean(o.get("description", ""))
        if len(text) < MIN_CHARS or text in seen:
            continue
        seen.add(text)
        tid, name = techniques[o["target_ref"]]
        out.append({"id": o["id"], "query": text, "technique": tid, "names_technique": name.lower() in text.lower()})
    return out


def score(index: KnowledgeIndex, queries: list[dict]) -> dict:
    ranks, family = [], []
    for q in queries:
        docs = unique_docs(index.search(q["query"], k=FETCH))[:10]
        parent = q["technique"].split(".")[0]
        ranks.append(next((i + 1 for i, d in enumerate(docs) if d == f"attack-{q['technique']}"), None))
        family.append(next((i + 1 for i, d in enumerate(docs)
                            if d.removeprefix("attack-").split(".")[0] == parent), None))

    def summary(rows: list[int | None], suffix: str = "") -> dict:
        return {**{f"hit@{k}{suffix}": round(sum(r is not None and r <= k for r in rows) / len(rows), 4) for k in KS},
                f"mrr@10{suffix}": round(sum(1 / r for r in rows if r) / len(rows), 4)}

    plain = [r for r, q in zip(ranks, queries, strict=True) if not q["names_technique"]]
    return {**summary(ranks), **summary(family, "_family"),
            "excluding_queries_that_name_the_technique": {"queries": len(plain), **summary(plain)}}


def main() -> None:
    index = KnowledgeIndex.load(PROJECT_ROOT / "data" / "index")
    index.embedder = SentenceTransformerEmbedder(index.manifest["embedder"].split(":", 1)[1])
    fields = ("chunk_id", "doc_id", "source_id", "source_type", "title", "url", "publisher", "section", "page",
              "text", "metadata")
    lexical = KnowledgeIndex.build([Chunk(**{k: c[k] for k in fields}) for c in index.chunks], HashingEmbedder())

    pool = load_queries()
    corpus = "\n".join(" ".join(c["text"].split()) for c in index.chunks)
    mapping = load_yaml_config("mitre_mapping.yaml")
    families = set(re.findall(r"T\d{4}", json.dumps(mapping)))
    rng = random.Random(SEED)
    result: dict = {
        "query_source": "MITRE ATT&CK procedure examples (STIX 'uses' relationships); labels assigned by MITRE",
        "seed": SEED, "pool_size": len(pool), "project_scope_families": sorted(families),
        "index": {k: index.manifest[k] for k in ("embedder", "chunks", "documents")}, "sets": {}}
    for name, candidates in {
        "all_techniques": pool,
        "project_scope": [q for q in pool if q["technique"].split(".")[0] in families],
    }.items():
        sample = rng.sample(candidates, min(SAMPLE, len(candidates)))
        overlap = sum(q["query"] in corpus for q in sample)
        result["sets"][name] = {
            "available": len(candidates), "queries": len(sample),
            "distinct_techniques": len({q["technique"] for q in sample}),
            "queries_found_verbatim_in_index": overlap,
            "dense": score(index, sample), "lexical_baseline": score(lexical, sample),
            "relationship_ids": [q["id"] for q in sample]}
    out = PROJECT_ROOT / "evaluation" / "results" / "rag_independent_evaluation.json"
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({**result, "sets": {n: {k: v for k, v in s.items() if k != "relationship_ids"}
                                         for n, s in result["sets"].items()}}, indent=2))


if __name__ == "__main__":
    main()

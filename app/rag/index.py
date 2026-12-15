"""FAISS knowledge index: build, persist, load and search.

Files written to the index directory:
  index.faiss     - FAISS IndexFlatIP over L2-normalised embeddings (cosine similarity)
  chunks.jsonl    - one chunk record per FAISS row (same order)
  manifest.json   - embedder, dimension, build time, per-source chunk counts
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import faiss

from app.rag.documents import Chunk
from app.rag.embeddings import Embedder
from app.rag.safety import detect_injection


class KnowledgeIndex:
    def __init__(self, index: faiss.Index, chunks: list[dict[str, Any]], manifest: dict[str, Any],
                 embedder: Embedder | None = None):
        self.index = index
        self.chunks = chunks
        self.manifest = manifest
        self.embedder = embedder
        self.by_id = {c["chunk_id"]: c for c in chunks}

    # ------------------------------------------------------------------ build
    @classmethod
    def build(cls, chunks: list[Chunk], embedder: Embedder, sources: list[dict] | None = None) -> "KnowledgeIndex":
        if not chunks:
            raise ValueError("No chunks to index")
        ids = [c.chunk_id for c in chunks]
        if len(set(ids)) != len(ids):
            raise ValueError("Duplicate chunk IDs")
        t = time.time()
        records = []
        for c in chunks:
            d = c.to_dict()
            hits = detect_injection(c.text)
            d["injection_suspected"] = bool(hits)
            d["injection_patterns"] = hits
            records.append(d)
        texts = [f"{c.title}. {c.section}. {c.text}" for c in chunks]
        vecs = embedder.embed(texts)
        index = faiss.IndexFlatIP(vecs.shape[1])
        index.add(vecs)
        per_source: dict[str, int] = {}
        for c in chunks:
            per_source[c.source_id] = per_source.get(c.source_id, 0) + 1
        manifest = {
            "embedder": embedder.name, "dim": int(vecs.shape[1]), "chunks": len(chunks),
            "documents": len({c.doc_id for c in chunks}), "chunks_per_source": per_source,
            "sources": sources or [], "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "build_seconds": round(time.time() - t, 2), "faiss_index": "IndexFlatIP (cosine on normalised vectors)",
            "injection_suspected_chunks": sum(r["injection_suspected"] for r in records),
        }
        return cls(index, records, manifest, embedder)

    # ------------------------------------------------------------ persistence
    def save(self, directory: str | Path) -> None:
        d = Path(directory)
        d.mkdir(parents=True, exist_ok=True)
        faiss.write_index(self.index, str(d / "index.faiss"))
        with open(d / "chunks.jsonl", "w", encoding="utf-8") as fh:
            for c in self.chunks:
                fh.write(json.dumps(c, ensure_ascii=False) + "\n")
        (d / "manifest.json").write_text(json.dumps(self.manifest, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, directory: str | Path, embedder: Embedder | None = None) -> "KnowledgeIndex":
        d = Path(directory)
        index = faiss.read_index(str(d / "index.faiss"))
        with open(d / "chunks.jsonl", encoding="utf-8") as fh:
            chunks = [json.loads(line) for line in fh if line.strip()]
        manifest = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
        if index.ntotal != len(chunks):
            raise ValueError(f"Index/chunk mismatch: {index.ntotal} vectors vs {len(chunks)} chunks")
        return cls(index, chunks, manifest, embedder)

    @staticmethod
    def exists(directory: str | Path) -> bool:
        d = Path(directory)
        return all((d / f).exists() for f in ("index.faiss", "chunks.jsonl", "manifest.json"))

    # ----------------------------------------------------------------- search
    def search(self, query: str, k: int = 5, source_types: list[str] | None = None,
               exclude_suspected_injection: bool = False) -> list[dict[str, Any]]:
        if self.embedder is None:
            raise RuntimeError("Index loaded without an embedder; cannot embed queries")
        if self.embedder.name != self.manifest["embedder"]:
            raise RuntimeError(f"Embedder mismatch: index built with {self.manifest['embedder']}, "
                               f"query embedder is {self.embedder.name}. Rebuild the index.")
        query = " ".join(str(query).split())[:2000]
        if not query:
            return []
        q = self.embedder.embed([query])
        # over-fetch so that filters can still return k results
        fetch = min(self.index.ntotal, max(k * 8, 50) if (source_types or exclude_suspected_injection) else k)
        scores, idxs = self.index.search(q, fetch)
        out = []
        for s, i in zip(scores[0], idxs[0]):
            if i < 0:
                continue
            c = self.chunks[int(i)]
            if source_types and c["source_type"] not in source_types:
                continue
            if exclude_suspected_injection and c.get("injection_suspected"):
                continue
            out.append({**c, "score": round(float(s), 4), "citation_id": c["chunk_id"]})
            if len(out) >= k:
                break
        return out

    def get_chunk(self, chunk_id: str) -> dict[str, Any] | None:
        return self.by_id.get(chunk_id)


def citation_label(c: dict[str, Any]) -> str:
    loc = f"p. {c['page']}" if c.get("page") else c.get("section", "")
    return f"[{c['chunk_id']}] {c['title']} — {loc} — {c['url']}"

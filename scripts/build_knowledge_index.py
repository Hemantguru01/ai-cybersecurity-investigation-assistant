"""(Re)build the FAISS knowledge index from knowledge_base/.

Usage:
  python scripts/build_knowledge_index.py                 # sentence-transformers (default)
  python scripts/build_knowledge_index.py --backend hashing   # lexical fallback, NOT semantic
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.core.config import get_settings  # noqa: E402
from app.core.logging import configure_logging  # noqa: E402
from app.rag.builder import build_index  # noqa: E402
from app.rag.embeddings import make_embedder  # noqa: E402


def main() -> None:
    configure_logging()
    s = get_settings()
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", default=s.embedding_backend, choices=["sentence-transformers", "hashing"])
    ap.add_argument("--model", default=s.embedding_model)
    ap.add_argument("--out", default=str(s.index_dir))
    a = ap.parse_args()
    t = time.time()
    emb = make_embedder(a.backend, a.model)
    idx = build_index(s.knowledge_dir, ROOT, emb, Path(a.out))
    m = dict(idx.manifest)
    m.pop("sources", None)
    print(json.dumps(m, indent=2))
    print(f"total build time {time.time() - t:.1f}s -> {a.out}")


if __name__ == "__main__":
    main()

"""Build the knowledge index from knowledge_base/sources.yaml."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from app.core.logging import get_logger
from app.core.utils import sha256_bytes
from app.rag.documents import Document, chunk_document, load_attack, load_markdown, load_pdf
from app.rag.embeddings import Embedder
from app.rag.index import KnowledgeIndex

log = get_logger(__name__)


def raw_path(kb_dir: Path, source: dict) -> Path:
    ext = {"pdf": ".pdf", "stix": ".json"}.get(source["format"], "")
    return kb_dir / "raw" / f"{source['id']}{ext}"


def load_sources(kb_dir: Path) -> list[dict[str, Any]]:
    return yaml.safe_load((kb_dir / "sources.yaml").read_text(encoding="utf-8"))["sources"]


def collect_documents(kb_dir: Path, project_root: Path) -> tuple[list[Document], list[dict], dict | None]:
    docs: list[Document] = []
    used: list[dict] = []
    catalog = None
    for src in load_sources(kb_dir):
        entry = {k: src.get(k) for k in ("id", "title", "publisher", "url", "license", "source_type", "note")}
        if src["format"] == "markdown":
            folder = project_root / src["path"]
            files = sorted(folder.glob("*.md"))
            for f in files:
                docs.append(load_markdown(f))
            entry.update(status="loaded", files=[f.name for f in files])
        else:
            p = raw_path(kb_dir, src)
            if not p.exists():
                log.warning("Source %s not downloaded (%s); skipping. Run scripts/fetch_knowledge.py", src["id"], p)
                entry.update(status="missing")
                used.append(entry)
                continue
            entry["sha256"] = sha256_bytes(p.read_bytes())
            if src["format"] == "stix":
                d, catalog = load_attack(p, src)
                docs.extend(d)
                entry.update(status="loaded", documents=len(d))
            elif src["format"] == "pdf":
                d = load_pdf(p, src)
                docs.append(d)
                entry.update(status="loaded", pages=d.metadata.get("pages"))
        used.append(entry)
    return docs, used, catalog


def build_index(kb_dir: Path, project_root: Path, embedder: Embedder, out_dir: Path) -> KnowledgeIndex:
    docs, sources, catalog = collect_documents(kb_dir, project_root)
    chunks = [c for d in docs for c in chunk_document(d)]
    log.info("Embedding %d chunks from %d documents with %s", len(chunks), len(docs), embedder.name)
    idx = KnowledgeIndex.build(chunks, embedder, sources)
    idx.save(out_dir)
    if catalog is not None:
        meta = next((s for s in sources if s["id"] == "mitre-attack-enterprise"), {})
        (kb_dir / "attack_catalog.json").write_text(json.dumps({
            "source": "MITRE ATT&CK Enterprise (STIX 2.1)", "url": meta.get("url"),
            "sha256": meta.get("sha256"),
            "notice": "© The MITRE Corporation. This work is reproduced and distributed with the permission "
                      "of The MITRE Corporation. Used under the ATT&CK Terms of Use.",
            "techniques": catalog}, indent=1, ensure_ascii=False), encoding="utf-8")
    return idx

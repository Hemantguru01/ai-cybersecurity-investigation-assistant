"""Document loading and chunking for the knowledge base.

Loaders: MITRE ATT&CK STIX bundle, PDF (pypdf), project markdown.
Each chunk keeps provenance metadata: source id, title, URL, section/page and a
stable citation ID of the form ``<doc_id>::<section>::<n>``.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

CHUNK_SIZE = 900
CHUNK_OVERLAP = 150


@dataclass
class Section:
    name: str
    text: str
    page: int | None = None


@dataclass
class Document:
    doc_id: str
    title: str
    url: str
    source_id: str
    source_type: str
    publisher: str
    sections: list[Section]
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Chunk:
    chunk_id: str  # also the citation ID
    doc_id: str
    source_id: str
    source_type: str
    title: str
    url: str
    publisher: str
    section: str
    page: int | None
    text: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _slug(s: str, max_len: int = 40) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:max_len] or "section"


def clean_text(text: str) -> str:
    text = text.replace("\u00ad", "")
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", text)   # control characters
    text = re.sub(r"(\w)-\n(\w)", r"\1\2", text)          # de-hyphenate line breaks
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\s*\n\s*", "\n", text)
    text = re.sub(r"\n(?=[a-z,;])", " ", text)              # join wrapped lines
    text = re.sub(r"\(Citation: [^)]*\)", "", text)         # ATT&CK inline citation markers
    return text.strip()


def split_text(text: str, size: int = CHUNK_SIZE, overlap: int = CHUNK_OVERLAP) -> list[str]:
    """Sentence-aware splitting into ~size character chunks with overlap."""
    text = " ".join(text.split())
    if len(text) <= size:
        return [text] if text else []
    sentences = re.split(r"(?<=[.!?;:])\s+", text)
    chunks, cur = [], ""
    for s in sentences:
        while len(s) > size:  # very long sentence: hard split
            head, s = s[:size], s[size - overlap:]
            if cur:
                chunks.append(cur)
                cur = ""
            chunks.append(head)
        if len(cur) + len(s) + 1 <= size:
            cur = f"{cur} {s}".strip()
        else:
            if cur:
                chunks.append(cur)
            tail = cur[-overlap:] if overlap and cur else ""
            tail = tail[tail.find(" ") + 1:] if " " in tail else tail
            cur = f"{tail} {s}".strip()
    if cur:
        chunks.append(cur)
    return chunks


def chunk_document(doc: Document, size: int = CHUNK_SIZE, overlap: int = CHUNK_OVERLAP) -> list[Chunk]:
    out: list[Chunk] = []
    for sec in doc.sections:
        sec_key = f"p{sec.page}" if sec.page is not None else _slug(sec.name)
        for n, piece in enumerate(split_text(sec.text, size, overlap)):
            if len(piece) < 40:
                continue
            out.append(Chunk(
                chunk_id=f"{doc.doc_id}::{sec_key}::{n}",
                doc_id=doc.doc_id, source_id=doc.source_id, source_type=doc.source_type,
                title=doc.title, url=doc.url, publisher=doc.publisher, section=sec.name, page=sec.page,
                text=piece, metadata=doc.metadata,
            ))
    return out


# ----------------------------------------------------------------- loaders
def load_markdown(path: Path, publisher: str = "This project") -> Document:
    raw = Path(path).read_text(encoding="utf-8")
    meta: dict[str, str] = {}
    body = raw
    m = re.match(r"^---\n(.*?)\n---\n", raw, re.S)
    if m:
        for line in m.group(1).splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                meta[k.strip()] = v.strip().strip('"')
        body = raw[m.end():]
    sections: list[Section] = []
    current, buf = "Introduction", []
    for line in body.splitlines():
        if line.startswith("## "):
            if "".join(buf).strip():
                sections.append(Section(current, "\n".join(buf).strip()))
            current, buf = line[3:].strip(), []
        else:
            buf.append(line)
    if "".join(buf).strip():
        sections.append(Section(current, "\n".join(buf).strip()))
    doc_id = meta.get("doc_id") or _slug(Path(path).stem)
    return Document(doc_id=doc_id, title=meta.get("title", Path(path).stem), url=meta.get("url", str(path)),
                    source_id="curated", source_type=meta.get("source_type", "curated"), publisher=publisher,
                    sections=sections, metadata={"project_authored": True})


def load_pdf(path: Path, source: dict) -> Document:
    from pypdf import PdfReader

    reader = PdfReader(str(path))
    sections = []
    for i, page in enumerate(reader.pages):
        try:
            txt = clean_text(page.extract_text() or "")
        except Exception:  # noqa: BLE001 - a single bad page must not abort ingestion
            txt = ""
        if len(txt) > 80:
            sections.append(Section(name=f"page {i + 1}", text=txt, page=i + 1))
    return Document(doc_id=source["id"], title=source["title"], url=source["url"], source_id=source["id"],
                    source_type=source["source_type"], publisher=source["publisher"], sections=sections,
                    metadata={"pages": len(reader.pages), "note": source.get("note")})


def iter_attack_techniques(bundle: dict) -> Iterable[dict]:
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ext = next((r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if not ext or not ext.get("external_id", "").startswith("T"):
            continue
        yield {
            "technique_id": ext["external_id"],
            "name": obj.get("name", ""),
            "url": ext.get("url", f"https://attack.mitre.org/techniques/{ext['external_id'].replace('.', '/')}/"),
            "description": obj.get("description", ""),
            "detection": obj.get("x_mitre_detection", ""),
            "tactics": [p["phase_name"] for p in obj.get("kill_chain_phases", [])
                        if p.get("kill_chain_name") == "mitre-attack"],
            "platforms": obj.get("x_mitre_platforms", []),
            "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique")),
            "version": obj.get("x_mitre_version"),
            "modified": obj.get("modified"),
        }


def load_attack(path: Path, source: dict) -> tuple[list[Document], dict[str, dict]]:
    bundle = json.loads(Path(path).read_text(encoding="utf-8"))
    techniques = sorted(iter_attack_techniques(bundle), key=lambda t: t["technique_id"])
    names = {t["technique_id"]: t["name"] for t in techniques}
    docs, catalog = [], {}
    for t in techniques:
        tid = t["technique_id"]
        full_name = t["name"]
        if t["is_subtechnique"]:
            parent = tid.split(".")[0]
            full_name = f"{names.get(parent, parent)}: {t['name']}"
        catalog[tid] = {"name": t["name"], "full_name": full_name, "url": t["url"], "tactics": t["tactics"],
                        "is_subtechnique": t["is_subtechnique"]}
        header = (f"MITRE ATT&CK technique {tid} {full_name}. Tactics: {', '.join(t['tactics']) or 'n/a'}. "
                  f"Platforms: {', '.join(t['platforms']) or 'n/a'}.")
        sections = [Section("description", f"{header} {clean_text(t['description'])}")]
        if t["detection"]:
            sections.append(Section("detection", f"Detection guidance for {tid} {full_name}: "
                                                 f"{clean_text(t['detection'])}"))
        docs.append(Document(doc_id=f"attack-{tid}", title=f"{tid} {full_name}", url=t["url"],
                             source_id=source["id"], source_type="mitre_attack", publisher=source["publisher"],
                             sections=sections, metadata={"technique_id": tid, "tactics": t["tactics"]}))
    return docs, catalog

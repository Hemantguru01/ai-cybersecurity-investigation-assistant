"""Download the public knowledge sources listed in knowledge_base/sources.yaml
into knowledge_base/raw/ (git-ignored). Existing files are kept unless --force.

Usage: python scripts/fetch_knowledge.py [--force]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.rag.builder import load_sources, raw_path  # noqa: E402

MAX_BYTES = 120 * 1024 * 1024


def main(force: bool) -> int:
    kb = ROOT / "knowledge_base"
    (kb / "raw").mkdir(parents=True, exist_ok=True)
    failures = 0
    for src in load_sources(kb):
        if src["format"] == "markdown":
            continue
        dest = raw_path(kb, src)
        if dest.exists() and not force:
            print(f"[skip] {src['id']} already present ({dest.stat().st_size} bytes)")
            continue
        print(f"[get ] {src['id']} <- {src['url']}")
        try:
            with httpx.stream("GET", src["url"], follow_redirects=True, timeout=120,
                              headers={"User-Agent": "cia-knowledge-fetcher/1.0"}) as r:
                r.raise_for_status()
                tmp = dest.with_suffix(dest.suffix + ".part")
                size = 0
                with open(tmp, "wb") as fh:
                    for chunk in r.iter_bytes():
                        size += len(chunk)
                        if size > MAX_BYTES:
                            raise RuntimeError("download exceeds size limit")
                        fh.write(chunk)
            head = tmp.read_bytes()[:5]
            if src["format"] == "pdf" and head != b"%PDF-":
                raise RuntimeError("downloaded file is not a PDF")
            tmp.replace(dest)
            print(f"       saved {size} bytes")
        except Exception as exc:  # noqa: BLE001
            failures += 1
            print(f"[FAIL] {src['id']}: {exc}")
    return 1 if failures else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    sys.exit(main(ap.parse_args().force))

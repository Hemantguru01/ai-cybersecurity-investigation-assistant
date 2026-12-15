"""Ingestion evaluation: correctness against the injected-defect manifest of the
synthetic demo CSV, plus throughput for each sample/synthetic file.

Usage: python -m evaluation.scripts.evaluate_ingestion
"""

from __future__ import annotations

import json
import tempfile
import time
from collections import Counter
from pathlib import Path

from app.core.config import PROJECT_ROOT, Settings
from app.database.repository import Repository
from app.ingestion.service import IngestionService

OUT = PROJECT_ROOT / "evaluation" / "results"
FILES = ["data/samples/demo_auth_logs.csv", "data/samples/demo_network_system_events.json",
         "data/samples/windows_security_sample.json", "data/synthetic/synthetic_auth_full.csv",
         "data/synthetic/synthetic_network_system.jsonl"]


def fresh(tmp: Path) -> tuple[Repository, IngestionService]:
    s = Settings(data_dir=tmp / "runtime", models_dir=tmp / "models", index_dir=tmp / "index")
    s.ensure_dirs()
    repo = Repository(s.database_path)
    return repo, IngestionService(repo, s)


def main() -> None:
    exp = json.loads((PROJECT_ROOT / "evaluation" / "datasets" / "ingestion_expected.json").read_text())
    out: dict = {"correctness": {}, "throughput": []}
    with tempfile.TemporaryDirectory() as td:
        repo, svc = fresh(Path(td) / "c")
        data = (PROJECT_ROOT / exp["file"]).read_bytes()
        s, events = svc.ingest_bytes(Path(exp["file"]).name, data)
        reasons = Counter(e.reason.split(":", 1)[0] for e in s.errors)  # reason code without detail
        flags = Counter(f for e in events for f in e.quality_flags)
        checks = {
            "total_records": (s.total_records, exp["total_records"]),
            "rejected": (s.rejected, exp["expected_rejected"]),
            "rejection_reasons": (dict(reasons), exp["expected_rejections"]),
            "duplicates_in_file": (s.duplicates_in_file, exp["expected_duplicates_in_file"]),
            "accepted": (s.accepted, exp["expected_accepted_on_empty_db"]),
            "invalid_src_ip_flags": (flags.get("invalid_src_ip", 0), exp["expected_flags"]["invalid_src_ip"]),
        }
        s2, _ = svc.ingest_bytes(Path(exp["file"]).name, data)
        checks["reupload_accepted"] = (s2.accepted, 0)
        checks["reupload_duplicates_existing"] = (s2.duplicates_existing, exp["expected_accepted_on_empty_db"])
        out["correctness"] = {k: {"actual": a, "expected": e, "pass": a == e} for k, (a, e) in checks.items()}
        out["correctness_all_pass"] = all(v["pass"] for v in out["correctness"].values())

        for i, f in enumerate(FILES):
            p = PROJECT_ROOT / f
            if not p.exists():
                continue
            _, svc = fresh(Path(td) / f"t{i}")
            b = p.read_bytes()
            t = time.perf_counter()
            s, _ = svc.ingest_bytes(p.name, b)
            sec = time.perf_counter() - t
            out["throughput"].append({"file": f, "bytes": len(b), "records": s.total_records, "accepted": s.accepted,
                                      "rejected": s.rejected, "seconds": round(sec, 3),
                                      "records_per_second": round(s.total_records / sec) if sec else None})
    out["note"] = "All files are SYNTHETIC. Throughput includes parsing, normalisation, validation and SQLite insert."
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "ingestion_evaluation.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()

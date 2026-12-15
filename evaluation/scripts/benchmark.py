"""Latency benchmark of the main workflow, run in-process through the FastAPI app
(TestClient: no network hop, so HTTP/socket overhead is excluded).

Uses the deployed model (models/isolation_forest), the real knowledge index
(data/index, sentence-transformers) and the OFFLINE deterministic analyst; LLM
latency is not measured because no LLM credentials are used by this script.
A fresh temporary database is used, so the project's runtime DB is not touched.

Usage: python -m evaluation.scripts.benchmark
"""

from __future__ import annotations

import json
import os
import platform
import statistics
import tempfile
import time
from pathlib import Path

from fastapi.testclient import TestClient

from app.api.main import create_app
from app.api.state import AppState
from app.core.config import PROJECT_ROOT, Settings
from app.investigation.providers import OfflineAnalyst

OUT = PROJECT_ROOT / "evaluation" / "results"
SAMPLES = PROJECT_ROOT / "data" / "samples"
REPEAT = 20


def timed(fn):
    t = time.perf_counter()
    r = fn()
    return r, (time.perf_counter() - t) * 1000


def stats(xs: list[float]) -> dict:
    xs = sorted(xs)
    return {"n": len(xs), "median_ms": round(statistics.median(xs), 1),
            "p95_ms": round(xs[min(len(xs) - 1, int(0.95 * len(xs)))], 1), "max_ms": round(xs[-1], 1)}


def main() -> None:
    res: dict = {}
    with tempfile.TemporaryDirectory() as td:
        s = Settings(data_dir=Path(td) / "runtime", llm_provider="offline")
        state = AppState(s, provider=OfflineAnalyst())
        with TestClient(create_app(s, state), base_url="http://127.0.0.1") as c:
            _, ms = timed(lambda: state.index)
            res["knowledge_index_load_ms"] = round(ms, 1)
            r, ms = timed(lambda: c.post("/ingest", params={"process": False}, files={
                "file": ("demo_auth_logs.csv", (SAMPLES / "demo_auth_logs.csv").read_bytes())}))
            res["ingest_demo_csv_ms"] = round(ms, 1)
            r, ms = timed(lambda: c.post("/ingest", files={"file": (
                "demo_network_system_events.json", (SAMPLES / "demo_network_system_events.json").read_bytes())}))
            res["ingest_demo_json_plus_pipeline_ms"] = round(ms, 1)
            res["pipeline_run"] = r.json()["pipeline"]
            pipe = [timed(lambda: c.post("/pipeline/run"))[1] for _ in range(5)]
            res["pipeline_rerun"] = stats(pipe)

            incs = c.get("/incidents").json()
            res["incidents"] = len(incs)
            for name, fn in {
                "GET /incidents": lambda: c.get("/incidents"),
                "GET /incidents/{id}": lambda: c.get(f"/incidents/{incs[0]['incident_id']}"),
                "GET /events?user=": lambda: c.get("/events", params={"user": "user12", "limit": 100}),
                "GET /alerts": lambda: c.get("/alerts"),
                "GET /knowledge/search": lambda: c.get("/knowledge/search",
                                                       params={"q": "password spraying many accounts", "k": 5}),
            }.items():
                fn()  # warm-up
                res[name] = stats([timed(fn)[1] for _ in range(REPEAT)])
            inv_times = []
            for i in incs:
                r, ms = timed(lambda: c.post(f"/incidents/{i['incident_id']}/investigate"))
                assert r.status_code == 200
                inv_times.append(ms)
            res["POST /incidents/{id}/investigate (offline analyst, includes RAG)"] = stats(inv_times)
            rep_times = [timed(lambda: c.post(f"/incidents/{i['incident_id']}/report"))[1] for i in incs]
            res["POST /incidents/{id}/report"] = stats(rep_times)
    res["environment"] = {"python": platform.python_version(), "platform": platform.platform(),
                          "processor": platform.processor(), "logical_cpus": os.cpu_count(),
                          "note": "In-process TestClient; single run on a developer laptop; numbers vary by machine."}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "benchmark.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()

"""Run the API as a real server on this computer and measure latency, reliability, input handling and access control.

Starts and stops its own servers on free local ports with temporary databases, so the project's data is not touched.
Timings depend on the machine and its load. Nothing outside this computer is contacted.

Usage: python -m evaluation.scripts.evaluate_api   (about 5 minutes)
"""

from __future__ import annotations

import csv
import io
import json
import os
import random
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import httpx

from app.core.config import PROJECT_ROOT
from scripts import generate_synthetic_data as gen

OUT = PROJECT_ROOT / "evaluation" / "results" / "api_evaluation.json"
SAMPLES = PROJECT_ROOT / "data" / "samples"
KEY = "evaluation-only-key"
HEADER = b"timestamp,user,src_ip,event_type,outcome\n"
GOOD = b"2026-11-01T00:00:00Z,u1,10.0.0.1,login,failure\n"


@contextmanager
def server(root: Path, name: str, api_key: str | None = None):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith("CIA_")}
    env |= {"CIA_DATA_DIR": str(root / name), "CIA_LLM_PROVIDER": "offline"}
    if api_key:
        env["CIA_API_KEY"] = api_key
    log = root / f"{name}.log"
    with open(log, "w", encoding="utf-8") as fh:
        proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.api.main:create_app", "--factory", "--host", "127.0.0.1",
             "--port", str(port), "--log-level", "warning"],
            cwd=PROJECT_ROOT, stdout=fh, stderr=subprocess.STDOUT, env=env)
        try:
            with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=600) as client:
                for _ in range(300):
                    try:
                        client.get("/health")
                        break
                    except httpx.TransportError:
                        time.sleep(0.3)
                else:
                    raise RuntimeError(f"server did not start: {log.read_text(encoding='utf-8')[-500:]}")
                yield client, log
        finally:
            if os.name == "nt":  # a venv python.exe on Windows is a launcher with a child process
                subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True, check=False)
            else:
                proc.terminate()
            proc.wait(timeout=30)


def timed(fn, *args, **kw):
    t = time.perf_counter()
    r = fn(*args, **kw)
    return r, (time.perf_counter() - t) * 1000


def stats(ms: list[float]) -> dict:
    s = sorted(ms)
    return {"n": len(s), "median_ms": round(statistics.median(s), 1), "p95_ms": round(s[int(0.95 * (len(s) - 1))], 1),
            "max_ms": round(s[-1], 1)}


def code(client: httpx.Client, method: str, url: str, **kw) -> int:
    return client.request(method, url, **kw).status_code


def load_and_latency(c: httpx.Client) -> dict:
    for f in ("demo_auth_logs.csv", "demo_network_system_events.json"):
        c.post("/ingest", files={"file": (f, (SAMPLES / f).read_bytes())}).raise_for_status()
    ids = [i["incident_id"] for i in c.get("/incidents").json()]
    for i in ids:
        c.post(f"/incidents/{i}/investigate").raise_for_status()
    requests = {
        "list incidents": ("GET", "/incidents"), "incident detail": ("GET", "/incidents/{id}"),
        "list events": ("GET", "/events?limit=100"), "list alerts": ("GET", "/alerts"),
        "list anomalies": ("GET", "/anomalies"),
        "knowledge search": ("GET", "/knowledge/search?q=password+spraying+many+accounts"),
        "investigate (offline analyst)": ("POST", "/incidents/{id}/investigate"),
        "generate report": ("POST", "/incidents/{id}/report")}

    def send(method: str, url: str, n: int) -> tuple[int, float]:
        r, ms = timed(c.request, method, url.replace("{id}", ids[n % len(ids)]))
        return r.status_code, ms

    latency, codes = {}, Counter()
    for name, (method, url) in requests.items():
        done = [send(method, url, n) for n in range(100 if method == "GET" else 50)]
        latency[name] = stats([ms for _, ms in done])
        codes.update(s for s, _ in done)
    kinds = list(requests.values())
    start = time.perf_counter()
    with ThreadPoolExecutor(10) as pool:
        parallel = list(pool.map(lambda n: send(*kinds[n % len(kinds)], n), range(400)))
    seconds = time.perf_counter() - start
    return {"latency": latency, "sequential_status_codes": dict(codes),
            "ten_parallel_clients": {"status_codes": dict(Counter(s for s, _ in parallel)),
                                     "requests_per_second": round(len(parallel) / seconds, 1),
                                     **stats([ms for _, ms in parallel])}}


def bad_input(c: httpx.Client) -> dict:
    event = b'{"timestamp":"2026-11-01T00:00:02Z","user":"%s","event_type":"login","outcome":"failure"}'
    uploads = {
        "empty file": ("a.csv", b""), "wrong extension": ("a.exe", b"MZ"), "NUL bytes": ("a.csv", b"\x00\x01"),
        "invalid UTF-8": ("a.csv", b"\xff\xfe\xfa"), "truncated JSON": ("a.json", b'[{"a":1'),
        "JSON number": ("a.json", b"42"), "JSON array of numbers": ("a.json", b"[1,2,null]"),
        "JSON nested 100,000 deep": ("a.json", b"[" * 100_000), "header only": ("a.csv", HEADER),
        "unreadable time": ("a.csv", HEADER + b"nope,u,10.0.0.1,login,failure\n"),
        "year 9999999": ("a.csv", HEADER + b"9999999-01-01,u,10.0.0.1,login,failure\n"),
        "unclosed quote": ("a.csv", HEADER + b'2026-11-01T00:00:00Z,"u,10.0.0.1,login,failure\n'),
        "500 KB field": ("a.csv", HEADER + GOOD.replace(b"u1", b"u" * 500_000)),
        "path in file name": ("../../x.csv", HEADER + GOOD),
        "good and bad lines": ("a.jsonl", event % b"u2" + b"\nnot json\n[]\n"),
        "21 MB file": ("a.csv", b"a" * (21 * 2**20)), "NaN value": ("a.json", b'[{"timestamp":NaN,"user":"x"}]'),
        "invalid Unicode escape": ("a.json", b"[" + event % b"\\ud800" + b"]")}
    out = {}
    for name, (fname, body) in uploads.items():
        r = c.post("/ingest", params={"process": False}, files={"file": (fname, body)})
        s = r.json().get("summary", {}) if r.status_code == 200 else {}
        out[f"upload: {name}"] = {"status": r.status_code, **{k: s[k] for k in ("accepted", "rejected") if k in s}}
    review = f"/incidents/{c.get('/incidents').json()[0]['incident_id']}/review"
    json_type = {"Content-Type": "application/json"}
    for name, method, url, kw in (
            ("unknown incident", "GET", "/incidents/nope", {}),
            ("SQL text in an ID", "GET", "/incidents/' OR 1=1--", {}),
            ("SQL text in a filter", "GET", "/events", {"params": {"user": "' OR '1'='1"}}),
            ("limit too large", "GET", "/events?limit=999999", {}),
            ("negative offset", "GET", "/events?offset=-1", {}),
            ("huge offset", "GET", "/events?offset=99999999999999999999999", {}),
            ("unknown category", "GET", "/events?category=zzz", {}),
            ("501-character query", "GET", "/knowledge/search?q=" + "a" * 501, {}),
            ("empty review", "POST", review, {}),
            ("invalid Unicode in a review", "POST", review,
             {"content": '{"analyst":"a","notes":"\\ud800"}', "headers": json_type})):
        out[f"request: {name}"] = {"status": code(c, method, url, **kw)}
    return {"cases": out, "server_errors": sum(v["status"] >= 500 for v in out.values()),
            "healthy_afterwards": code(c, "GET", "/health") == 200}


def access_control(root: Path) -> dict:
    with server(root, "auth", api_key=KEY) as (c, log):
        unprotected, total = [], 0
        for path, methods in c.get("/openapi.json").json()["paths"].items():
            url = path.replace("{", "").replace("}", "")
            for m in methods:
                total += 1
                if {code(c, m, url), code(c, m, url, headers={"X-API-Key": "wrong"})} != {401}:
                    unprotected.append(f"{m.upper()} {path}")
        good = {"X-API-Key": KEY}
        wrong = Counter(code(c, "GET", "/alerts", headers={"X-API-Key": f"g{i}"}) for i in range(200))
        visible = c.get("/status", headers=good).text + log.read_text(encoding="utf-8")
        return {"endpoints": total, "open_without_the_key": unprotected,
                "status_with_the_right_key": code(c, "GET", "/incidents", headers=good),
                "status_of_200_wrong_keys": dict(wrong), "key_found_in_status_or_log": KEY in visible}


def scale(root: Path) -> list[dict]:
    g = gen.Gen(random.Random(7))
    users = gen.make_users(g.rng)
    gen.benign_activity(g, users)
    gen.inject_attacks(g, users)
    cols, out, total = ["timestamp", "user", "src_ip", "host", "event_type", "outcome"], [], 0
    with server(root, "scale") as (c, _):
        for copy in range(8):
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(cols)
            w.writerows([f"{r['user']}_{copy}" if k == "user" else r[k] for k in cols] for r in g.auth)
            r, ms = timed(c.post, "/ingest", params={"process": False},
                          files={"file": (f"s{copy}.csv", buf.getvalue().encode())})
            n = r.json()["summary"]["accepted"]
            total += n
            if copy in (0, 3, 7):
                p, pms = timed(c.post, "/pipeline/run")
                p.raise_for_status()
                out.append({"events": total, "upload_events_per_second": round(n / ms * 1000),
                            "analysis_seconds": round(pms / 1000, 1),
                            "analysis_events_per_second": round(total / pms * 1000)})
    return out


def main() -> None:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        root = Path(td)
        with server(root, "main") as (c, log):
            result = load_and_latency(c)
            result["bad_input"] = bad_input(c)
            result["foreign_requests"] = {
                "POST from another website": code(c, "POST", "/pipeline/run", headers={"Origin": "http://evil.example"}),
                "request for another host": code(c, "GET", "/health", headers={"Host": "evil.example"}),
                "API docs page": code(c, "GET", "/docs")}
            result["tracebacks_in_server_log"] = log.read_text(encoding="utf-8").count("Traceback")
        result["access_control"] = access_control(root)
        result["scale"] = scale(root)
    OUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

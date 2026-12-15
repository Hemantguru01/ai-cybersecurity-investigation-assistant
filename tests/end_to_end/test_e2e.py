"""End-to-end: demo sample files -> API ingestion -> rules + ML + correlation ->
investigation -> evidence validation -> report download.

Uses the SYNTHETIC demo samples, an Isolation Forest trained on the synthetic training
split, the offline deterministic analyst and the hashing test index (all offline).
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.api.main import create_app
from app.api.state import AppState
from app.investigation.providers import OfflineAnalyst
from tests.conftest import SAMPLES, make_settings


def test_full_workflow(tmp_path, trained_model_dir, hashing_index):
    s = make_settings(tmp_path, models_dir=trained_model_dir)
    with TestClient(create_app(s, AppState(s, index=hashing_index, provider=OfflineAnalyst())), base_url="http://127.0.0.1") as c:
        r1 = c.post("/ingest", params={"process": False},
                    files={"file": ("demo_auth_logs.csv", (SAMPLES / "demo_auth_logs.csv").read_bytes())}).json()
        assert r1["summary"]["accepted"] > 3000 and r1["summary"]["rejected"] > 0  # malformed rows rejected
        r2 = c.post("/ingest", files={"file": ("demo_network_system_events.json",
                                               (SAMPLES / "demo_network_system_events.json").read_bytes())}).json()
        assert r2["summary"]["accepted"] > 500
        run = r2["pipeline"]
        assert run["ml_model_version"] is not None and run["assessments"] > 1000

        status = c.get("/status").json()
        assert status["ml_model"]["synthetic_training_data"] is True

        incs = c.get("/incidents").json()
        assert incs
        crit = [i for i in incs if i["severity"] == "critical"]
        assert crit, [(i["title"], i["severity"]) for i in incs]
        chain = crit[0]
        assert "user12" in chain["entities"]["users"]
        assert {"AUTH-005", "SYS-001"} <= set(chain["rule_ids"])

        # port scan from the synthetic scenarios is detected
        assert any("NET-001" in i["rule_ids"] for i in incs)

        inv = c.post(f"/incidents/{chain['incident_id']}/investigate").json()
        assert inv["validation"]["valid"] is True, inv["validation"]["issues"]
        tids = {m["technique_id"] for m in inv["output"]["mitre_mappings"]}
        assert tids & {"T1110", "T1110.001"} and "T1078" in tids
        assert inv["output"]["human_review_required"] is True

        rep = c.post(f"/incidents/{chain['incident_id']}/report").json()
        md = c.get(rep["downloads"]["markdown"]).text
        assert "## 8." in md and "T1078" in md
        assert "not a confirmed" in md.lower()
        html = c.get(rep["downloads"]["html"]).text
        assert html.startswith("<!DOCTYPE html>") and "<script" not in html.lower()

        # every investigation of every incident validates cleanly
        for i in incs:
            v = c.post(f"/incidents/{i['incident_id']}/investigate").json()
            assert v["validation"]["valid"] is True, (i["title"], v["validation"]["issues"])

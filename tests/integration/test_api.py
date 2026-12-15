"""API integration tests (FastAPI TestClient; offline analyst; hashing test index)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.api.main import create_app
from app.api.state import AppState
from app.investigation.providers import OfflineAnalyst
from tests.conftest import make_settings
from tests.unit.test_investigation import scenario_csv


@pytest.fixture
def client(tmp_path, hashing_index):
    s = make_settings(tmp_path, max_upload_mb=1)
    st = AppState(s, index=hashing_index, provider=OfflineAnalyst())
    with TestClient(create_app(s, st), base_url="http://127.0.0.1") as c:
        yield c


@pytest.fixture
def loaded(client):
    r = client.post("/ingest", files={"file": ("scenario.csv", scenario_csv(), "text/csv")})
    assert r.status_code == 200, r.text
    return client, r.json()


def test_health_and_status(client):
    assert client.get("/health").json()["status"] == "ok"
    st = client.get("/status").json()
    assert st["counts"]["events"] == 0
    assert st["llm_provider"] == "offline-deterministic-analyst"
    assert st["ml_model"] is None
    assert "local-development" in st["security_boundary"]


def test_ingest_and_query(loaded):
    client, body = loaded
    s = body["summary"]
    assert s["accepted"] == 15 and s["rejected"] == 0
    assert body["pipeline"]["alerts"] >= 1 and body["pipeline"]["incidents"] >= 1

    page = client.get("/events", params={"user": "alice", "outcome": "failure"}).json()
    assert page["total"] == 8 and all(e["user"] == "alice" for e in page["items"])
    eid = page["items"][0]["event_id"]
    assert client.get(f"/events/{eid}").json()["event_id"] == eid
    assert client.get("/events/evt_missing").status_code == 404

    alerts = client.get("/alerts").json()
    assert {"AUTH-001", "AUTH-005"} <= {a["rule_id"] for a in alerts}
    assert client.get(f"/alerts/{alerts[0]['alert_id']}").status_code == 200
    assert client.get("/alerts", params={"severity": "bogus"}).status_code == 422
    assert client.get("/ingestions").json()[0]["accepted"] == 15

    # re-upload is idempotent (duplicates detected)
    r = client.post("/ingest", files={"file": ("scenario.csv", scenario_csv(), "text/csv")}).json()
    assert r["summary"]["accepted"] == 0 and r["summary"]["duplicates_existing"] == 15


@pytest.mark.parametrize("name,content,code", [
    ("evil.exe", b"MZ....", 415),
    ("empty.csv", b"", 400),
    ("bad.json", b"{not json", 400),
])
def test_ingest_rejects_bad_uploads(client, name, content, code):
    assert client.post("/ingest", files={"file": (name, content)}).status_code == code


def test_ingest_rejects_oversized_upload(client):
    big = b"timestamp,username\n" + b"2026-01-01T00:00:00Z,a\n" * 60000  # > 1 MB limit
    assert client.post("/ingest", files={"file": ("big.csv", big)}).status_code == 413


def test_path_traversal_filename_is_sanitised(client):
    r = client.post("/ingest", files={"file": ("../../etc/x.csv", scenario_csv())})
    assert r.status_code == 200
    assert "/" not in r.json()["summary"]["source_file"] and ".." not in r.json()["summary"]["source_file"]


def test_incident_investigation_report_review_flow(loaded):
    client, _ = loaded
    incs = client.get("/incidents").json()
    inc = next(i for i in incs if "alice" in i["entities"].get("users", []))
    iid = inc["incident_id"]

    assert client.post(f"/incidents/{iid}/report").status_code == 409  # needs an investigation first

    detail = client.get(f"/incidents/{iid}").json()
    assert detail["timeline_total"] >= 9 and detail["alerts"]

    inv = client.post(f"/incidents/{iid}/investigate").json()
    assert inv["validation"]["valid"] is True
    assert inv["output"]["human_review_required"] is True
    assert client.get(f"/investigations/{inv['investigation_id']}").status_code == 200
    assert client.get(f"/incidents/{iid}/investigations").json()[0]["investigation_id"] == inv["investigation_id"]
    assert client.get("/investigations").json()

    rep = client.post(f"/incidents/{iid}/report").json()
    rid = rep["report_id"]
    j = client.get(f"/reports/{rid}").json()
    assert len(j["sections"]) == 11
    md = client.get(f"/reports/{rid}", params={"format": "markdown", "download": True})
    assert md.headers["content-type"].startswith("text/markdown")
    assert f'{rid}.md' in md.headers["content-disposition"]
    html = client.get(f"/reports/{rid}", params={"format": "html"})
    assert "default-src 'none'" in html.headers["content-security-policy"]
    assert client.get("/reports", params={"incident_id": iid}).json()
    assert client.get("/reports/rpt_missing").status_code == 404

    r = client.post(f"/incidents/{iid}/review", json={"status": "closed", "review_state": "reviewed_benign",
                                                     "analyst": "analyst1", "notes": "Approved change"})
    assert r.status_code == 200
    assert client.get(f"/incidents/{iid}").json()["incident"]["review_state"] == "reviewed_benign"
    assert len(client.get(f"/incidents/{iid}/reviews").json()) == 1
    assert client.post(f"/incidents/{iid}/review", json={"analyst": "a1"}).status_code == 422
    assert client.post(f"/incidents/{iid}/review", json={"status": "superseded", "analyst": "a1"}).status_code == 422


def test_missing_incident_404s(client):
    assert client.get("/incidents/inc_x").status_code == 404
    assert client.post("/incidents/inc_x/investigate").status_code == 404
    assert client.post("/incidents/inc_x/review", json={"notes": "x", "analyst": "a1"}).status_code == 404


def test_knowledge_search(client):
    r = client.get("/knowledge/search", params={"q": "password spraying", "k": 3}).json()
    assert len(r["results"]) == 3 and r["embedder"].startswith("hashing")
    r = client.get("/knowledge/search", params={"q": "brute force", "source_type": "mitre_attack"}).json()
    assert all(x["source_type"] == "mitre_attack" for x in r["results"])
    assert client.get("/knowledge/search", params={"q": "x"}).status_code == 422


def test_knowledge_search_without_index(tmp_path):
    s = make_settings(tmp_path)
    with TestClient(create_app(s, AppState(s, provider=OfflineAnalyst())), base_url="http://127.0.0.1") as c:
        r = c.get("/knowledge/search", params={"q": "brute force"})
        assert r.status_code == 503 and "not found" in r.json()["detail"]


def test_api_key_enforced(tmp_path, hashing_index):
    s = make_settings(tmp_path, api_key="test-only-key")
    with TestClient(create_app(s, AppState(s, index=hashing_index, provider=OfflineAnalyst())), base_url="http://127.0.0.1") as c:
        assert c.get("/health").status_code == 200
        assert c.get("/status").status_code == 401
        assert c.get("/status", headers={"X-API-Key": "wrong"}).status_code == 401
        assert c.get("/status", headers={"X-API-Key": "test-only-key"}).status_code == 200


def test_requests_from_other_sites_are_refused(client):
    assert client.get("/health", headers={"Host": "evil.example"}).status_code == 400
    assert client.get("/health", headers={"Host": "127.0.0.1.evil.example"}).status_code == 400
    for origin in ("http://evil.example", "http://127.0.0.1.evil.example", "null", "http://[bad"):
        r = client.post("/ingest", headers={"Origin": origin}, files={"file": ("a.csv", scenario_csv(), "text/csv")})
        assert r.status_code == 403, origin
    assert client.get("/status").json()["counts"]["events"] == 0
    for host in ("localhost:8000", "127.0.0.1:8000", "[::1]:8000"):
        assert client.get("/health", headers={"Host": host, "Origin": f"http://{host}"}).status_code == 200


def test_hostile_input_is_rejected_without_a_server_error(client):
    def upload(name, body):
        return client.post("/ingest", params={"process": False}, files={"file": (name, body)})

    good = '{"timestamp":"2026-11-01T00:00:00Z","user":"u1","event_type":"login","outcome":"failure"}'
    deep = "[" * 100_000
    assert upload("a.json", deep).status_code == 400
    bad_user = good.replace("u1", "\\ud800")
    nested = good[:-1] + ',"x":' + '{"a":' * 200 + "1" + "}" * 200 + "}"
    for name, body in {"a.jsonl": "\n".join([good, bad_user, nested, deep]),
                       "b.json": f"[{good.replace('u1', 'u2')},{bad_user},{nested},7]"}.items():
        r = upload(name, body)
        assert r.status_code == 200, r.text
        s = r.json()["summary"]
        assert (s["accepted"], s["rejected"]) == (1, 3)
        reasons = " ".join(e["reason"] for e in s["errors"])
        assert "invalid_unicode" in reasons and "nested_too_deeply" in reasons
    assert client.get("/events", params={"offset": 10**23}).status_code == 422


def test_invalid_unicode_in_a_review_is_rejected(loaded):
    client, _ = loaded
    iid = client.get("/incidents").json()[0]["incident_id"]
    r = client.post(f"/incidents/{iid}/review", content='{"analyst":"a","notes":"\\ud800"}',
                    headers={"Content-Type": "application/json"})
    assert r.status_code == 422

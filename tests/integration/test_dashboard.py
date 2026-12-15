"""Dashboard configuration and page tests (Streamlit AppTest against an in-process API)."""

from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from app.api.main import create_app
from app.api.state import AppState
from app.core.config import PROJECT_ROOT, Settings
from app.dashboard import api_client
from app.investigation.providers import OfflineAnalyst
from tests.conftest import make_settings
from tests.unit.test_investigation import scenario_csv

PAGES = sorted((PROJECT_ROOT / "app" / "dashboard" / "app_pages").glob("*.py"))


def test_dashboard_settings_are_read_from_dotenv(tmp_path, monkeypatch):
    """A key set only in .env must reach both the API and the dashboard."""
    for name in ("CIA_API_KEY", "CIA_DASHBOARD_API_URL"):
        monkeypatch.delenv(name, raising=False)
    (tmp_path / ".env").write_text("CIA_API_KEY=test-only-key\nCIA_DASHBOARD_API_URL=http://127.0.0.1:9999/\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(api_client, "get_settings", Settings)
    assert api_client.base_url() == "http://127.0.0.1:9999"
    assert api_client.client().headers["X-API-Key"] == "test-only-key"


def test_unreachable_backend_gives_actionable_error(monkeypatch):
    def refuse(*_a, **_k):
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(api_client, "client", lambda: type("C", (), {"request": staticmethod(refuse)})())
    with pytest.raises(api_client.ApiError, match="uvicorn"):
        api_client.post("/pipeline/run")


@pytest.mark.parametrize("populated", [False, True], ids=["empty", "populated"])
@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.stem)
def test_pages_render_without_exceptions(page, populated, tmp_path, hashing_index, monkeypatch):
    s = make_settings(tmp_path)
    with TestClient(create_app(s, AppState(s, index=hashing_index, provider=OfflineAnalyst())), base_url="http://127.0.0.1") as c:
        if populated:
            assert c.post("/ingest", files={"file": ("s.csv", scenario_csv())}).status_code == 200
        monkeypatch.setattr(api_client, "client", lambda: c)
        api_client.get.clear()
        at = AppTest.from_file(str(page), default_timeout=60).run()
        assert not at.exception, at.exception
        assert not at.error, [e.value for e in at.error]


def test_upload_form_ingests_file_and_shows_counts(tmp_path, hashing_index, monkeypatch):
    s = make_settings(tmp_path)
    with TestClient(create_app(s, AppState(s, index=hashing_index, provider=OfflineAnalyst())), base_url="http://127.0.0.1") as c:
        monkeypatch.setattr(api_client, "client", lambda: c)
        api_client.get.clear()
        at = AppTest.from_file(str(next(p for p in PAGES if p.stem == "ingest")), default_timeout=60).run()
        at.file_uploader[0].upload("s.csv", scenario_csv(), "text/csv")
        at.button[0].click().run()
        assert not at.exception, at.exception
        stored = c.get("/ingestions").json()
        assert len(stored) == 1 and stored[0]["accepted"] > 0
        assert {m.label: m.value for m in at.metric}["Accepted"] == str(stored[0]["accepted"])


def test_dashboard_listens_on_this_computer_only():
    import tomllib

    from app.core.config import PROJECT_ROOT
    cfg = tomllib.loads((PROJECT_ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8"))
    assert cfg["server"]["address"] == "127.0.0.1"

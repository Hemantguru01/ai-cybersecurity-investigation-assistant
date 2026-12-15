"""Persistence tests: data survives a new Repository/AppState, re-correlation keeps analyst work."""

from __future__ import annotations

from datetime import datetime, timezone

from app.core.pipeline import Pipeline
from app.core.utils import make_id
from app.database.repository import Repository
from app.ingestion.service import IngestionService
from app.investigation.providers import OfflineAnalyst
from app.investigation.service import InvestigationService
from app.schemas.detection import Incident, ReviewRecord
from tests.unit.test_investigation import scenario_csv

T0 = datetime(2026, 11, 2, 10, tzinfo=timezone.utc)


def incident(iid: str, **kw) -> Incident:
    base = dict(incident_id=iid, title="t", severity="medium", severity_rationale=[], correlation_rationale=[],
                alert_ids=["alr_1"], assessment_ids=[], event_ids=["evt_1"], entities={"users": ["alice"]},
                first_seen=T0, last_seen=T0, rule_ids=["AUTH-001"], created_at=T0, updated_at=T0)
    base.update(kw)
    return Incident(**base)


def test_state_survives_new_repository(settings):
    repo = Repository(settings.database_path)
    IngestionService(repo, settings).ingest_bytes("scenario.csv", scenario_csv())
    Pipeline(repo, settings).run()
    inc = repo.list_incidents()[0]
    inv = InvestigationService(repo, settings, None, OfflineAnalyst(), ml_available=False).investigate(inc.incident_id)

    repo2 = Repository(settings.database_path)  # simulates an application restart
    assert repo2.count("events") == 15
    assert repo2.get_incident(inc.incident_id).status == "investigating"
    got = repo2.get_investigation(inv.investigation_id)
    assert got.output == inv.output and got.validation == inv.validation
    assert repo2.last_pipeline_run() is not None


def test_upsert_preserves_review_and_supersedes(repo):
    repo.upsert_incidents([incident("inc_a"), incident("inc_b"), incident("inc_c")])
    a = repo.get_incident("inc_a")
    a.status, a.review_state = "closed", "reviewed_false_positive"
    repo.update_incident(a)
    repo.save_review(ReviewRecord(review_id=make_id("rev", "inc_b"), incident_id="inc_b", analyst="a1",
                                  notes="looked at it", created_at=T0))

    stats = repo.upsert_incidents([incident("inc_a", severity="high")])
    assert stats == {"created": 0, "updated": 1, "superseded": 1, "removed": 1}
    a2 = repo.get_incident("inc_a")
    assert a2.severity == "high" and a2.status == "closed" and a2.review_state == "reviewed_false_positive"
    assert repo.get_incident("inc_b").status == "superseded"      # reviewed -> kept, superseded
    assert repo.get_incident("inc_c") is None                     # untouched -> removed
    assert [i.incident_id for i in repo.list_incidents()] == ["inc_a"]
    assert len(repo.list_incidents(include_superseded=True)) == 2


def test_rerunning_pipeline_is_stable(settings, repo):
    IngestionService(repo, settings).ingest_bytes("scenario.csv", scenario_csv())
    p = Pipeline(repo, settings)
    p.run()
    first = sorted(i.incident_id for i in repo.list_incidents())
    p.run()
    assert sorted(i.incident_id for i in repo.list_incidents()) == first  # deterministic IDs

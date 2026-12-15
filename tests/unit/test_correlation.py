import copy
from datetime import datetime, timedelta, timezone

import pytest

from app.core.config import load_yaml_config
from app.correlation.engine import CorrelationEngine
from app.schemas.detection import Alert, AnomalyAssessment
from tests.conftest import ev, frame

T0 = datetime(2026, 10, 1, 10, 0, tzinfo=timezone.utc)


def alert(aid, rule, minutes, user=None, ips=None, sev="medium", dur=5, host=None, observed=None, users=None,
          src_ip=None, events=None):
    ents = {}
    if user:
        ents["user"] = user
    if ips:
        ents["src_ips"] = ips
    if src_ip:
        ents["src_ip"] = src_ip
    if users:
        ents["users"] = users
    if host:
        ents["host"] = host
    start = T0 + timedelta(minutes=minutes)
    return Alert(alert_id=aid, rule_id=rule, rule_name=rule, severity=sev, title=aid, rationale="r", explanation="e",
                 event_ids=events or [f"evt_{aid}"], first_seen=start, last_seen=start + timedelta(minutes=dur),
                 entities=ents, observed=observed or {}, rule_config={}, created_at=T0)


def anomaly(aid, user, minutes, score=0.7, thr=0.5, anomalous=True):
    ws = T0 + timedelta(minutes=minutes)
    return AnomalyAssessment(assessment_id=aid, model_name="isolation_forest", model_version="v", entity=user,
                             window_start=ws, window_end=ws + timedelta(hours=1), anomaly_score=score, threshold=thr,
                             is_anomalous=anomalous, features={}, event_ids=[f"evt_{aid}"], limitations="l",
                             created_at=T0)


@pytest.fixture
def engine():
    return CorrelationEngine(load_yaml_config("correlation.yaml"))


def test_links_same_user_within_gap(engine):
    inc = engine.correlate([alert("a1", "AUTH-001", 0, user="alice"), alert("a2", "AUTH-005", 30, user="alice")], [])
    assert len(inc) == 1 and inc[0].alert_ids == ["a1", "a2"]
    assert any("share account ['alice']" in r for r in inc[0].correlation_rationale)


def test_no_link_when_gap_exceeded(engine):
    inc = engine.correlate([alert("a1", "AUTH-001", 0, user="alice"), alert("a2", "AUTH-001", 300, user="alice")], [])
    assert len(inc) == 2


def test_time_proximity_alone_never_links(engine):
    inc = engine.correlate([alert("a1", "AUTH-001", 0, user="alice", ips=["192.0.2.1"]),
                            alert("a2", "AUTH-001", 1, user="bob", ips=["192.0.2.2"])], [])
    assert len(inc) == 2


def test_strong_user_and_ip_link_spans_a_day(engine):
    inc = engine.correlate([alert("a1", "AUTH-005", 0, user="alice", ips=["192.0.2.1"]),
                            alert("a2", "AUTH-004", 600, user="alice", ips=["192.0.2.1"])], [])
    assert len(inc) == 1


def test_spray_links_by_ip_not_by_targeted_accounts(engine):
    spray = alert("s1", "AUTH-002", 0, src_ip="192.0.2.45", users=["alice", "bob"])
    unrelated = alert("a1", "AUTH-001", 10, user="alice", ips=["10.0.0.5"])
    same_ip = alert("a2", "AUTH-001", 20, user="carol", ips=["192.0.2.45"])
    inc = engine.correlate([spray, unrelated, same_ip], [])
    groups = sorted(sorted(i.alert_ids) for i in inc)
    assert groups == [["a1"], ["a2", "s1"]]


def test_ignored_entities_do_not_link(engine):
    inc = engine.correlate([alert("a1", "SYS-001", 0, user="system"), alert("a2", "SYS-001", 5, user="system")], [])
    assert len(inc) == 2


def test_follow_on_activity_links_later_alerts(engine):
    a5 = alert("a5", "AUTH-005", 0, user="alice", ips=["192.0.2.23"], sev="high",
               observed={"success_ip_familiar": False, "success_src_ip": "192.0.2.23"})
    sys = alert("s1", "SYS-001", 14 * 60 + 10, user="alice", sev="high", host="srv")
    events = frame([ev((T0 + timedelta(hours=14)).isoformat(), outcome="success", src_ip="192.0.2.23",
                       eid="evt_followon0000000000")])
    assert len(engine.correlate([a5, sys], [])) == 2                 # no events -> no follow-on link
    inc = engine.correlate([a5, sys], [], events=events)
    assert len(inc) == 1 and "evt_followon0000000000" in inc[0].event_ids
    assert inc[0].severity == "critical"
    # follow-on is disabled for a familiar success IP
    a5f = a5.model_copy(update={"observed": {"success_ip_familiar": True, "success_src_ip": "192.0.2.23"}})
    assert len(engine.correlate([a5f, sys], [], events=events)) == 2


def test_anomaly_attachment_and_ml_only_incidents(engine):
    a1 = alert("a1", "AUTH-001", 0, user="alice")
    inc = engine.correlate([a1], [anomaly("m1", "alice", 30), anomaly("m2", "bob", 0, score=0.6),
                                  anomaly("m3", "carol", 0, anomalous=False)], standalone_threshold=0.65)
    by_alerts = {tuple(i.alert_ids): i for i in inc}
    assert by_alerts[("a1",)].assessment_ids == ["m1"]
    assert by_alerts[("a1",)].severity == "high"  # medium + ML corroboration
    assert len(inc) == 1  # bob's 0.6 is below the standalone threshold; carol not anomalous
    inc2 = engine.correlate([], [anomaly("m2", "bob", 0, score=0.7), anomaly("m4", "bob", 60, score=0.8)],
                            standalone_threshold=0.65)
    assert len(inc2) == 1 and inc2[0].severity == "low" and inc2[0].assessment_ids == ["m2", "m4"]
    assert "ML-only" in inc2[0].correlation_rationale[0]


def test_severity_escalation_rules():
    cfg = load_yaml_config("correlation.yaml")
    e = CorrelationEngine(cfg)
    three = [alert("a1", "AUTH-001", 0, user="u"), alert("a2", "AUTH-003", 1, user="u"),
             alert("a3", "AUTH-006", 2, user="u")]
    assert e.correlate(three, [])[0].severity == "high"
    two = three[:2]
    assert e.correlate(two, [])[0].severity == "medium"
    cfg2 = copy.deepcopy(cfg)
    cfg2["severity"]["escalate_if_distinct_rules_at_least"] = 2
    assert CorrelationEngine(cfg2).correlate(two, [])[0].severity == "high"


def test_incident_ids_are_deterministic(engine):
    alerts = [alert("a1", "AUTH-001", 0, user="alice"), alert("a2", "AUTH-005", 3, user="alice")]
    assert engine.correlate(alerts, [])[0].incident_id == engine.correlate(list(reversed(alerts)), [])[0].incident_id


def test_curated_correlation_cases(engine):
    """Expected groupings from evaluation/datasets/correlation_cases.json."""
    import json
    from app.core.config import PROJECT_ROOT
    cases = json.loads((PROJECT_ROOT / "evaluation" / "datasets" / "correlation_cases.json").read_text())
    from evaluation.scripts.evaluate_correlation import run_case
    for case in cases["cases"]:
        result = run_case(engine, case)
        assert result["correct"], case["name"]


def test_low_priority_anomaly_stays_visible_but_does_not_raise_severity(engine):
    low = anomaly("m1", "alice", 30).model_copy(update={"priority": "low"})
    a1 = alert("a1", "AUTH-001", 0, user="alice")
    inc = engine.correlate([a1], [low])[0]
    assert inc.assessment_ids == ["m1"] and inc.severity == "medium"
    both = engine.correlate([a1], [low, anomaly("m2", "alice", 60)])[0]
    assert both.severity == "high"  # a normal-priority window still corroborates
    ml_only = engine.correlate([], [low], standalone_threshold=0.65)
    assert len(ml_only) == 1 and any("low priority" in r for r in ml_only[0].correlation_rationale)

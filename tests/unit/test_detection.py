import copy

import pandas as pd
import pytest

from app.core.config import load_yaml_config
from app.detection.rules import RuleEngine
from tests.conftest import ev, frame


@pytest.fixture(scope="module")
def cfg():
    return load_yaml_config("detection_rules.yaml")


def run(cfg, rows, only=None, **overrides):
    c = copy.deepcopy(cfg)
    for rid in list(c["rules"]):
        if only and rid not in only:
            c["rules"][rid]["enabled"] = False
    for rid, vals in overrides.items():
        c["rules"][rid.replace("_", "-")].update(vals)
    return RuleEngine(c).run(frame(rows))


def failures(n, start="2026-10-01T10:00:00", step_s=30, user="alice", ip="192.0.2.10"):
    t0 = pd.Timestamp(start)
    return [ev(str(t0 + pd.Timedelta(seconds=i * step_s)), user=user, src_ip=ip) for i in range(n)]


# ------------------------------------------------------------------ AUTH-001
def test_auth001_fires_at_threshold_not_below(cfg):
    assert run(cfg, failures(4), only=["AUTH-001"]) == []
    alerts = run(cfg, failures(5), only=["AUTH-001"])
    assert len(alerts) == 1
    a = alerts[0]
    assert a.rule_id == "AUTH-001" and a.severity == "medium" and len(a.event_ids) == 5
    assert a.observed["max_failures_in_window"] == 5 and a.rule_config["threshold"] == 5
    assert "5 failed logins within 10 minutes" in a.explanation


def test_auth001_threshold_is_configurable(cfg):
    assert run(cfg, failures(5), only=["AUTH-001"], AUTH_001={"threshold": 6}) == []
    assert len(run(cfg, failures(3), only=["AUTH-001"], AUTH_001={"threshold": 3})) == 1


def test_auth001_high_severity_and_window(cfg):
    assert run(cfg, failures(20, step_s=10), only=["AUTH-001"])[0].severity == "high"
    # 6 failures spread 25 min apart never fall inside one 10-minute window (low and slow)
    assert run(cfg, failures(6, step_s=25 * 60), only=["AUTH-001"]) == []


def test_alert_ids_deterministic(cfg):
    a = run(cfg, failures(6), only=["AUTH-001"])
    b = run(cfg, failures(6), only=["AUTH-001"])
    assert a[0].alert_id == b[0].alert_id


# ------------------------------------------------------------------ AUTH-002
def spray(n_users, ip="192.0.2.45"):
    t0 = pd.Timestamp("2026-10-01T10:00:00")
    return [ev(str(t0 + pd.Timedelta(seconds=30 * i)), user=f"u{i}", src_ip=ip) for i in range(n_users)]


def test_auth002_password_spray(cfg):
    assert run(cfg, spray(7), only=["AUTH-002"]) == []
    a = run(cfg, spray(8), only=["AUTH-002"])
    assert len(a) == 1 and a[0].entities["src_ip"] == "192.0.2.45" and len(a[0].entities["users"]) == 8


# ------------------------------------------------------------------ AUTH-003
def test_auth003_multiple_ips(cfg):
    t0 = pd.Timestamp("2026-10-01T10:00:00")
    rows = [ev(str(t0 + pd.Timedelta(minutes=5 * i)), src_ip=f"192.0.2.{100 + i}") for i in range(4)]
    a = run(cfg, rows, only=["AUTH-003"])
    assert len(a) == 1 and a[0].observed["distinct_src_ips_in_window"] == 4
    assert run(cfg, rows[:3], only=["AUTH-003"]) == []
    # same 4 IPs but spread over 4 hours -> outside the 60-minute window
    spread = [ev(str(t0 + pd.Timedelta(minutes=70 * i)), src_ip=f"192.0.2.{100 + i}") for i in range(4)]
    assert run(cfg, spread, only=["AUTH-003"]) == []


# ------------------------------------------------------------------ AUTH-004
def baseline_logins(n, hour=9, ip="10.0.0.5", user="alice"):
    t0 = pd.Timestamp("2026-10-01")
    return [ev(str(t0 + pd.Timedelta(days=i, hours=hour)), user=user, outcome="success", src_ip=ip)
            for i in range(n)]


def test_auth004_requires_baseline(cfg):
    late = ev("2026-10-10T03:00:00", outcome="success", src_ip="192.0.2.77")
    assert run(cfg, baseline_logins(5) + [late], only=["AUTH-004"]) == []  # baseline too small


def test_auth004_unusual_hour_and_new_ip(cfg):
    late = ev("2026-10-20T03:00:00", outcome="success", src_ip="192.0.2.77")
    a = run(cfg, baseline_logins(16) + [late], only=["AUTH-004"])
    assert len(a) == 1 and a[0].severity == "medium" and a[0].observed["new_source_ip"] is True
    late_same_ip = ev("2026-10-20T03:00:00", outcome="success", src_ip="10.0.0.5")
    b = run(cfg, baseline_logins(16) + [late_same_ip], only=["AUTH-004"])
    assert b[0].severity == "low"
    usual = ev("2026-10-20T10:00:00", outcome="success")  # within 1h tolerance of 09:00
    assert run(cfg, baseline_logins(16) + [usual], only=["AUTH-004"]) == []


# ------------------------------------------------------------------ AUTH-005
def test_auth005_success_after_failures(cfg):
    rows = failures(5) + [ev("2026-10-01T10:03:00", outcome="success")]
    a = run(cfg, rows, only=["AUTH-005"])
    assert len(a) == 1 and a[0].severity == "high" and a[0].observed["success_ip_familiar"] is False
    assert len(a[0].event_ids) == 6
    assert run(cfg, failures(4) + [ev("2026-10-01T10:03:00", outcome="success")], only=["AUTH-005"]) == []


def test_auth005_familiar_ip_lower_severity(cfg):
    prior = [ev("2026-09-30T09:00:00", outcome="success", src_ip="192.0.2.10")]
    rows = prior + failures(5) + [ev("2026-10-01T10:03:00", outcome="success")]
    a = run(cfg, rows, only=["AUTH-005"])
    assert a[0].severity == "medium" and a[0].observed["success_ip_familiar"] is True


# ------------------------------------------------------------------ AUTH-006
def test_auth006_frequency_needs_baseline_and_spike(cfg):
    t0 = pd.Timestamp("2026-10-01T08:00:00")
    base = [ev(str(t0 + pd.Timedelta(hours=h, minutes=m)), outcome="success")
            for h in range(6) for m in (0, 20)]
    spike = [ev(str(t0 + pd.Timedelta(hours=10, seconds=20 * i)), outcome="failure") for i in range(35)]
    a = run(cfg, base + spike, only=["AUTH-006"])
    assert len(a) == 1 and a[0].observed["events_in_window"] == 35
    assert run(cfg, spike, only=["AUTH-006"]) == []  # no baseline -> silent


# ------------------------------------------------------------- NET / SYS
def test_net001_port_scan(cfg):
    t0 = pd.Timestamp("2026-10-01T10:00:00")
    rows = [ev(str(t0 + pd.Timedelta(seconds=i)), user=None, outcome="unknown", src_ip="10.0.9.99",
               category="network", event_type="connection", dst_ip="10.0.10.5", dst_port=20 + i, host=None)
            for i in range(30)]
    a = run(cfg, rows, only=["NET-001"])
    assert len(a) == 1 and a[0].observed["distinct_ports_in_window"] == 30
    assert run(cfg, rows[:24], only=["NET-001"]) == []


def test_sys001_sensitive_events(cfg):
    rows = [ev("2026-10-01T10:00:00", user="admin", outcome="unknown", category="system",
               event_type="audit_log_cleared", host="srv", src_ip=None),
            ev("2026-10-01T10:01:00", user="admin", outcome="unknown", category="system",
               event_type="service_started", host="srv", src_ip=None)]
    a = run(cfg, rows, only=["SYS-001"])
    assert len(a) == 1 and a[0].severity == "high"


def test_disabled_rule_and_empty_input(cfg):
    assert run(cfg, failures(10), only=["AUTH-002"]) == []
    assert RuleEngine(cfg).run(pd.DataFrame(columns=["event_id", "timestamp"])) == []

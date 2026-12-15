import numpy as np
import pandas as pd

from app.ml.features import FEATURE_NAMES, build_windows
from app.ml.model import AnomalyModel, chronological_split
from app.ml.training import binary_metrics
from tests.conftest import ev, frame


def test_feature_definitions_on_tiny_data():
    rows = [ev("2026-10-01T10:00:00", outcome="failure", src_ip="192.0.2.1"),
            ev("2026-10-01T10:00:10", outcome="failure", src_ip="192.0.2.1"),
            ev("2026-10-01T10:00:40", outcome="success", src_ip="192.0.2.2"),
            ev("2026-10-01T12:00:00", outcome="success", src_ip="192.0.2.2")]
    w = build_windows(frame(rows))
    first, second = w.iloc[0], w.iloc[1]
    assert first["n_events"] == 3 and first["n_failures"] == 2
    assert np.isclose(first["failure_ratio"], 2 / 3)
    assert first["n_distinct_src_ips"] == 2 and first["n_unfamiliar_src_ips"] == 2
    assert first["max_failure_streak"] == 2
    assert np.isclose(first["log_min_interarrival_s"], np.log1p(10))
    # 192.0.2.2 succeeded in the first window -> familiar in the second
    assert second["n_unfamiliar_src_ips"] == 0
    assert second["log_history_windows"] == np.log1p(1)
    assert set(FEATURE_NAMES) <= set(w.columns)


def test_features_do_not_use_future_data():
    past = [ev(f"2026-10-0{d}T09:00:00", outcome="success", src_ip="10.0.0.1") for d in range(1, 8)]
    future = [ev("2026-10-09T03:00:00", outcome="failure", src_ip="192.0.2.9") for _ in range(1)]
    w_without = build_windows(frame(past))
    w_with = build_windows(frame(past + future))
    cols = FEATURE_NAMES
    pd.testing.assert_frame_equal(w_without[cols].reset_index(drop=True),
                                  w_with[cols].iloc[: len(w_without)].reset_index(drop=True))


def test_labels_from_events():
    rows = [ev("2026-10-01T10:00:00", label="malicious"), ev("2026-10-01T11:00:00", label="benign")]
    w = build_windows(frame(rows))
    assert w["label"].tolist() == [1, 0]


def test_chronological_split_has_no_overlap(trained_model_dir):
    rows = [ev(str(pd.Timestamp("2026-10-01") + pd.Timedelta(hours=h)), outcome="success") for h in range(100)]
    w = build_windows(frame(rows))
    tr, va, te, cuts = chronological_split(w)
    assert tr["window_start"].max() < va["window_start"].min() <= va["window_start"].max() < te["window_start"].min()
    assert len(tr) + len(va) + len(te) == len(w)


def _windows(n=300, seed=0):
    rng = np.random.default_rng(seed)
    data = {f: rng.normal(size=n) for f in FEATURE_NAMES}
    data["log_history_windows"] = np.full(n, 3.0)
    w = pd.DataFrame(data)
    w["user"] = "u"
    w["window_start"] = pd.date_range("2026-10-01", periods=n, freq="h", tz="UTC")
    w["window_end"] = w["window_start"] + pd.Timedelta(hours=1)
    w["event_ids"] = [[f"evt_{i:020d}"] for i in range(n)]
    return w


def test_training_is_reproducible_and_persistable(tmp_path):
    w = _windows()
    m1, m2 = AnomalyModel.train(w), AnomalyModel.train(w)
    assert m1.metadata["model_version"] == m2.metadata["model_version"]
    np.testing.assert_allclose(m1.score(w), m2.score(w))
    m1.save(tmp_path / "m")
    loaded = AnomalyModel.load(tmp_path / "m")
    np.testing.assert_allclose(loaded.score(w), m1.score(w))
    assert loaded.metadata["features"] == FEATURE_NAMES and loaded.threshold == m1.threshold


def test_outlier_scores_higher_and_history_gate():
    w = _windows()
    m = AnomalyModel.train(w)
    out = w.iloc[[0]].copy()
    for f in FEATURE_NAMES:
        out[f] = 25.0
    assert m.score(out)[0] > np.quantile(m.score(w), 0.99)
    out["log_history_windows"] = 0.0  # cold start -> never flagged
    assert not m.flags(out, threshold=-1e9)[0]


def test_assessments_have_limitations_and_explanations(trained_model_dir):
    m = AnomalyModel.load(trained_model_dir / "isolation_forest")
    rows = [ev(str(pd.Timestamp("2026-10-01T09:00") + pd.Timedelta(days=d)), outcome="success", src_ip="10.0.0.1")
            for d in range(8)] + [ev(f"2026-10-10T03:00:{s:02d}", src_ip="192.0.2.99") for s in range(0, 60, 2)]
    a = m.assess(build_windows(frame(rows)))
    assert all("NOT probabilities" in x.limitations for x in a)
    top = max(a, key=lambda x: x.anomaly_score)
    assert top.window_start.hour == 3 and top.is_anomalous
    assert top.top_features and {"feature", "z_score"} <= set(top.top_features[0])


def test_binary_metrics():
    m = binary_metrics([1, 1, 0, 0, 0], [1, 0, 1, 0, 0])
    assert m["confusion_matrix"] == {"tn": 2, "fp": 1, "fn": 1, "tp": 1}
    assert m["precision"] == 0.5 and m["recall"] == 0.5 and m["false_positive_rate"] == round(1 / 3, 5)


TRIAGE = {"low_priority_mistyped_password": {"enabled": True, "max_failures": 2}}


def _last_window(rows, triage=TRIAGE):
    history = [ev(f"2026-10-0{d}T09:00:00", outcome="success", src_ip="10.0.0.1") for d in range(1, 8)]
    w = build_windows(frame(history + rows))
    return w.iloc[[-1]], bool(AnomalyModel.low_priority(w, triage)[-1])


def _attempts(outcomes, ip="10.0.0.1"):
    return [ev(f"2026-10-09T09:00:{i:02d}", outcome=o, src_ip=ip) for i, o in enumerate(outcomes)]


def test_mistyped_password_from_familiar_address_is_low_priority():
    assert _last_window(_attempts(["failure", "success"]))[1]
    assert _last_window(_attempts(["failure", "failure", "success"]))[1]


def test_low_priority_rule_does_not_cover_riskier_patterns():
    f, s = "failure", "success"
    assert not _last_window(_attempts([s]))[1]  # no failure: some other anomaly
    assert not _last_window(_attempts([f, f, f, s]))[1]  # too many failures
    assert not _last_window(_attempts([f, f]))[1]  # never recovered
    assert not _last_window(_attempts([s, f]))[1]  # ends in a failure
    assert not _last_window(_attempts([f, s], ip="192.0.2.9"))[1]  # new address
    assert not _last_window(_attempts([f, s], ip=None))[1]  # address missing from the log
    mixed = [ev("2026-10-09T09:00:00", outcome=f, src_ip="192.0.2.9"),
             ev("2026-10-09T09:00:09", outcome=s, src_ip="10.0.0.1")]
    assert not _last_window(mixed)[1]


def test_low_priority_rule_can_be_disabled_and_never_hides_a_window():
    off = {"low_priority_mistyped_password": {"enabled": False, "max_failures": 2}}
    assert not _last_window(_attempts(["failure", "success"]), off)[1]
    w, _ = _last_window(_attempts(["failure", "success"]))
    m = AnomalyModel.train(_windows())
    m.threshold = -1e9  # force the window to be anomalous
    a, plain = m.assess(w, TRIAGE)[0], m.assess(w)[0]
    assert a.is_anomalous and a.priority == "low" and "familiar" in a.priority_reason
    assert plain.priority == "normal" and a.anomaly_score == plain.anomaly_score

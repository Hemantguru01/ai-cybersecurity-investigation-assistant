"""Reproducible training + evaluation of the anomaly model on a labelled dataset.

Design (see docs/ML.md):
  * Unit: account-hour windows (app/ml/features.py).
  * Chronological 60/20/20 split by window start -> train / validation / test.
  * Isolation Forest is fit on TRAIN features only (labels unused for fitting).
  * The operating threshold is selected on VALIDATION (max F1); TEST is used once.
  * Supervised baselines (logistic regression, random forest) are trained on TRAIN
    labels and evaluated on TEST, because the synthetic dataset is labelled.
  * Rule-based baseline: a window is flagged if any of its events is evidence in an
    authentication alert.
"""

from __future__ import annotations

import json
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, precision_recall_curve, roc_auc_score, average_precision_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from app.core.config import Settings, load_yaml_config
from app.core.utils import sha256_bytes
from app.database.repository import Repository
from app.detection.rules import RuleEngine
from app.ingestion.service import IngestionService
from app.ml.features import FEATURE_NAMES, build_windows
from app.ml.model import AnomalyModel, chronological_split


def _rel(p) -> str:
    from app.core.config import PROJECT_ROOT
    try:
        return Path(p).resolve().relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        return Path(p).name


def binary_metrics(y_true, y_pred) -> dict[str, Any]:
    y_true = np.asarray(y_true).astype(int)
    y_pred = np.asarray(y_pred).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {"precision": round(precision, 4), "recall": round(recall, 4), "f1": round(f1, 4),
            "false_positive_rate": round(fpr, 5),
            "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
            "support_positive": int(tp + fn), "support_negative": int(tn + fp)}


def load_events(csv_path: Path, settings: Settings) -> tuple[pd.DataFrame, dict[str, str], str]:
    """Ingest a labelled CSV through the normal ingestion pipeline into a temp DB."""
    data = Path(csv_path).read_bytes()
    with tempfile.TemporaryDirectory() as td:
        repo = Repository(Path(td) / "train.sqlite3")
        IngestionService(repo, settings).ingest_bytes(Path(csv_path).name, data)
        df = repo.all_events_frame()
        with repo.connect() as conn:
            scen = {r[0]: json.loads(r[1]).get("scenario", "unknown")
                    for r in conn.execute("SELECT event_id, raw_json FROM events")}
    return df, scen, sha256_bytes(data)


def _best_f1_threshold(y, scores) -> tuple[float, float]:
    p, r, t = precision_recall_curve(y, scores)
    f1 = np.where(p + r > 0, 2 * p * r / np.maximum(p + r, 1e-12), 0)[:-1]
    i = int(np.argmax(f1))
    return float(t[i]), float(f1[i])


def per_scenario_recall(windows: pd.DataFrame, flagged: np.ndarray, scen: dict[str, str]) -> dict[str, dict]:
    stats: dict[str, dict] = defaultdict(lambda: {"windows": 0, "flagged": 0})
    for (_, row), f in zip(windows.iterrows(), flagged):
        names = {scen.get(e, "unknown") for e in row["event_ids"]}
        mal = sorted(n for n in names if n not in {"normal", "benign_forgotten_password", "unknown"})
        if row["label"] != 1:
            if "benign_forgotten_password" in names:
                s = stats["benign_forgotten_password (negative)"]
                s["windows"] += 1
                s["flagged"] += int(f)
            continue
        for n in mal:
            stats[n]["windows"] += 1
            stats[n]["flagged"] += int(f)
    return {k: {**v, "rate": round(v["flagged"] / v["windows"], 3) if v["windows"] else None}
            for k, v in sorted(stats.items())}


def evaluate_and_train(csv_path: Path, settings: Settings, model_dir: Path | None = None) -> dict[str, Any]:
    events, scen, file_hash = load_events(csv_path, settings)
    windows = build_windows(events)
    train, val, test, cuts = chronological_split(windows)

    model = AnomalyModel.train(train, extra_metadata={"training_dataset": str(Path(csv_path).name),
                                                       "training_dataset_sha256": file_hash,
                                                       "split": cuts, "synthetic_training_data": True})
    val_scores, test_scores = model.score(val), model.score(test)
    # Threshold is tuned on validation windows that pass the cold-start history gate
    vmask = AnomalyModel.has_history(val)
    thr, val_f1 = _best_f1_threshold(val["label"].values[vmask], val_scores[vmask])
    p99 = model.metadata["train_score_quantiles"]["0.99"]
    model.set_threshold(thr, "max F1 on validation split")

    results: dict[str, Any] = {
        "dataset": {"file": _rel(csv_path), "sha256": file_hash, "synthetic": True,
                    "events": int(len(events)), "windows": int(len(windows)),
                    "positive_windows": int(windows["label"].sum())},
        "split": {**cuts,
                  "train": {"windows": len(train), "positives": int(train["label"].sum())},
                  "validation": {"windows": len(val), "positives": int(val["label"].sum())},
                  "test": {"windows": len(test), "positives": int(test["label"].sum())}},
        "unit_of_analysis": "account x clock-hour window of authentication events",
        "features": FEATURE_NAMES,
    }
    y_test = test["label"].values
    if_pred = model.flags(test, test_scores, thr)
    results["isolation_forest"] = {
        "model_version": model.metadata["model_version"],
        "params": model.metadata["params"],
        "threshold": round(thr, 6),
        "threshold_selection": "max F1 on validation split",
        "validation_f1_at_threshold": round(val_f1, 4),
        "test": binary_metrics(y_test, if_pred),
        "test_roc_auc": round(float(roc_auc_score(y_test, test_scores)), 4),
        "test_average_precision": round(float(average_precision_score(y_test, test_scores)), 4),
        "test_at_train_p99_threshold": {"threshold": round(p99, 6),
                                        **binary_metrics(y_test, model.flags(test, test_scores, p99))},
        "test_without_history_gate": binary_metrics(y_test, test_scores >= thr),
        "history_gate": "windows of accounts with < 5 earlier active hours are never flagged (cold start)",
        "test_per_scenario_detection": per_scenario_recall(test, if_pred, scen),
    }
    triage = load_yaml_config("correlation.yaml", settings.config_dir)["anomaly"]
    normal_pred = if_pred & ~model.low_priority(test, triage)
    results["isolation_forest"]["test_normal_priority_only"] = {
        "definition": "flagged windows that are not marked low priority; low-priority windows count as not flagged",
        "rule": triage.get("low_priority_mistyped_password"), **binary_metrics(y_test, normal_pred)}

    # Supervised comparison (labels exist because the data is synthetic)
    Xtr, ytr = train[FEATURE_NAMES].to_numpy(float), train["label"].values
    Xte = test[FEATURE_NAMES].to_numpy(float)
    sup = {}
    for name, clf in {
        "logistic_regression": make_pipeline(StandardScaler(), LogisticRegression(class_weight="balanced", max_iter=2000)),
        "random_forest": RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=42, n_jobs=-1),
    }.items():
        clf.fit(Xtr, ytr)
        proba = clf.predict_proba(Xte)[:, 1]
        pred = proba >= 0.5
        sup[name] = {"threshold": 0.5, "test": binary_metrics(y_test, pred),
                     "test_roc_auc": round(float(roc_auc_score(y_test, proba)), 4),
                     "test_average_precision": round(float(average_precision_score(y_test, proba)), 4),
                     "test_per_scenario_detection": per_scenario_recall(test, pred, scen)}
    results["supervised_comparison"] = sup

    # Rule baseline on the same windows
    alerts = RuleEngine(load_yaml_config("detection_rules.yaml", settings.config_dir)).run(events)
    auth_ev = {e for a in alerts if a.rule_id.startswith("AUTH") for e in a.event_ids}
    rule_pred = np.array([any(e in auth_ev for e in ids) for ids in test["event_ids"]])
    results["rule_baseline"] = {"definition": "window flagged if any event is evidence in an AUTH-* alert",
                                "test": binary_metrics(y_test, rule_pred),
                                "test_per_scenario_detection": per_scenario_recall(test, rule_pred, scen)}
    union = rule_pred | if_pred
    results["rules_or_isolation_forest"] = {"test": binary_metrics(y_test, union)}

    if model_dir is not None:
        model.save(model_dir)
        results["saved_model_dir"] = _rel(model_dir)
    results["limitations"] = [
        "All data is synthetic; metrics describe performance on the generator's scenarios only and say nothing "
        "about real-world attacks.",
        "Supervised models learn the generator's patterns and are expected to look optimistic.",
        "Windows are labelled malicious if any contained event is labelled malicious.",
        "The test split covers only the last ~20% of the time range and contains few positive windows, "
        "so metrics have high variance.",
    ]
    return results

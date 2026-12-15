"""Score the SAVED anomaly model, unchanged, on synthetic datasets it has never seen, and check for leakage.

evaluate_ml.py retrains the model; this script only loads it. It reports:
  * bundled test split with accuracy, ROC-AUC, average precision and an "always benign" reference
  * seeds 2001-2020 (test period of each), pooled, with a seed bootstrap interval
  * a two-condition rule as a sanity baseline: any failure AND any address new to the account
  * leakage checks: shared events, attacks crossing a split, use of future events, use of labels

Limits: attack days, victims and patterns are fixed by the generator, so seeds are not independent samples of attacks.

Usage: python -m evaluation.scripts.evaluate_deployed_model
"""

from __future__ import annotations

import json
import tempfile
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, average_precision_score, balanced_accuracy_score, roc_auc_score

from app.core.config import PROJECT_ROOT, get_settings, load_yaml_config
from app.ml.features import FEATURE_NAMES, build_windows
from app.ml.model import AnomalyModel, chronological_split
from app.ml.training import binary_metrics, load_events
from evaluation.scripts.experiment_false_positives import COLS, synthetic_rows
from scripts import generate_synthetic_data as gen

OUT = PROJECT_ROOT / "evaluation" / "results" / "deployed_model_evaluation.json"
SEEDS = list(range(2001, 2021))
BENIGN = {"normal", "benign_forgotten_password", "unknown"}


def full_metrics(y, scores, pred) -> dict:
    return {**binary_metrics(y, pred), "accuracy": round(accuracy_score(y, pred), 4),
            "balanced_accuracy": round(balanced_accuracy_score(y, pred), 4),
            "roc_auc": round(roc_auc_score(y, scores), 4),
            "average_precision": round(average_precision_score(y, scores), 4)}


def wilson(k: int, n: int, z: float = 1.96) -> list[float]:
    p = k / n
    d, c = 1 + z * z / n, p + z * z / (2 * n)
    r = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return [round((c - r) / d, 3), round((c + r) / d, 3)]


def new_address_rule(w: pd.DataFrame) -> np.ndarray:
    return ((w["n_failures"] >= 1) & (w["n_unfamiliar_src_ips"] >= 1)).to_numpy()


def counts(y, pred) -> np.ndarray:
    y = np.asarray(y).astype(bool)
    return np.array([(y & pred).sum(), (~y & pred).sum(), (y & ~pred).sum(), (~y & ~pred).sum()])


def pooled(c) -> dict:
    tp, fp, fn, tn = (int(x) for x in c)
    p, r = tp / (tp + fp), tp / (tp + fn)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(p, 4), "recall": round(r, 4),
            "f1": round(2 * p * r / (p + r), 4), "false_positive_rate": round(fp / (fp + tn), 5)}


def leakage(events, windows, train, val, test, cuts) -> dict:
    ids = [{e for x in d["event_ids"] for e in x} for d in (train, val, test)]
    manifest = json.loads((PROJECT_ROOT / "data/synthetic/scenario_manifest.json").read_text(encoding="utf-8"))
    bounds = [pd.Timestamp(cuts["train_end"]), pd.Timestamp(cuts["val_end"])]
    future = {}
    for name, c in zip(("train_end", "val_end"), bounds, strict=True):
        key = ["user", "window_start"]
        past = build_windows(events[events["timestamp"] < c]).set_index(key)[FEATURE_NAMES]
        same = windows.set_index(key)[FEATURE_NAMES].loc[past.index]
        changed = (np.abs(past.to_numpy(float) - same.to_numpy(float)) > 1e-12).any(axis=1).sum()
        future[name] = {"windows": len(past), "changed_by_later_events": int(changed)}
    unlabelled = build_windows(events.assign(label=None))
    seen = set(map(tuple, train[FEATURE_NAMES].round(6).to_numpy()))
    twin = np.array([tuple(x) in seen for x in test[FEATURE_NAMES].round(6).to_numpy()])
    return {
        "events_shared_between_splits": len(ids[0] & ids[1]) + len(ids[0] & ids[2]) + len(ids[1] & ids[2]),
        "attacks_crossing_a_split": sum(pd.Timestamp(s["start"]) < c <= pd.Timestamp(s["end"])
                                        for s in manifest["scenarios"] for c in bounds),
        "use_of_future_events": future,
        "features_identical_without_labels": bool(np.allclose(
            unlabelled[FEATURE_NAMES].to_numpy(float), windows[FEATURE_NAMES].to_numpy(float))),
        "test_windows_identical_to_a_training_window": int(twin.sum()),
        "of_which_malicious": int((twin & (test["label"].to_numpy() == 1)).sum()),
    }


def main() -> None:
    settings = get_settings()
    triage = load_yaml_config("correlation.yaml", settings.config_dir)["anomaly"]
    model = AnomalyModel.load(settings.models_dir / "isolation_forest")
    events, _, _ = load_events(PROJECT_ROOT / "data/synthetic/synthetic_auth_full.csv", settings)
    windows = build_windows(events)
    train, val, test, cuts = chronological_split(windows)
    y, scores = test["label"].to_numpy().astype(int), model.score(test)
    flagged = model.flags(test, scores)
    normal = flagged & ~model.low_priority(test, triage)
    bundled = {"all_flagged": full_metrics(y, scores, flagged), "normal_priority": full_metrics(y, scores, normal)}
    for m in bundled.values():
        c = m["confusion_matrix"]
        m["recall_ci95_wilson"] = wilson(c["tp"], c["tp"] + c["fn"])
        m["precision_ci95_wilson"] = wilson(c["tp"], c["tp"] + c["fp"])

    per_seed: dict[str, list] = defaultdict(list)
    aucs, aps, by_attack = [], [], defaultdict(lambda: {"flagged": 0, "windows": 0})
    for seed in SEEDS:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "auth.csv"
            gen.write_csv(path, synthetic_rows(seed)[0], COLS)
            ev, scen, _ = load_events(path, settings)
        w = chronological_split(build_windows(ev))[2]
        yy, sc = w["label"].to_numpy().astype(int), model.score(w)
        f = model.flags(w, sc)
        per_seed["all_flagged"].append(counts(yy, f))
        per_seed["normal_priority"].append(counts(yy, f & ~model.low_priority(w, triage)))
        per_seed["rule_failure_and_new_address"].append(counts(yy, new_address_rule(w)))
        aucs.append(roc_auc_score(yy, sc))
        aps.append(average_precision_score(yy, sc))
        for ids, hit, label in zip(w["event_ids"], f, yy, strict=True):
            if label:
                name = next(scen[e] for e in ids if scen.get(e, "unknown") not in BENIGN)
                by_attack[name]["windows"] += 1
                by_attack[name]["flagged"] += int(hit)
    rng = np.random.default_rng(0)
    arr = np.array(per_seed["normal_priority"])
    boot = [pooled(arr[rng.integers(0, len(SEEDS), len(SEEDS))].sum(axis=0)) for _ in range(2000)]

    result = {
        "synthetic": True, "model_version": model.metadata["model_version"], "threshold": model.threshold,
        "bundled_test": {**bundled, "always_benign_accuracy": round(1 - y.mean(), 4),
                         "rule_failure_and_new_address": binary_metrics(y, new_address_rule(test)),
                         "roc_auc_of_new_address_feature_alone": round(roc_auc_score(y, test["n_unfamiliar_src_ips"]), 4)},
        "malicious_share": {n: round(float(d["label"].mean()), 4)
                            for n, d in (("train", train), ("validation", val), ("test", test))},
        "leakage_checks": leakage(events, windows, train, val, test, cuts),
        "fresh_seeds": {
            "seeds": SEEDS, **{k: pooled(np.sum(v, axis=0)) for k, v in per_seed.items()},
            "normal_priority_ci95_seed_bootstrap": {
                k: [round(float(np.quantile([b[k] for b in boot], q)), 3) for q in (0.025, 0.975)]
                for k in ("precision", "recall", "f1")},
            "roc_auc_mean": round(float(np.mean(aucs)), 4), "average_precision_mean": round(float(np.mean(aps)), 4),
            "all_flagged_by_attack": dict(by_attack)},
    }
    OUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

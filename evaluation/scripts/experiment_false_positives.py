"""Experiment: can Isolation Forest false positives be reduced without losing recall?

The "typo gate" uses the same code as the deployed low-priority rule (AnomalyModel.low_priority). Here a gated
window counts as not flagged; in the application it stays flagged and is marked low priority.
This script does not change the deployed model, its threshold or evaluation/results/ml_evaluation.json.

Protocol
  * Error analysis was done on the validation split of the seed-42 dataset. Its test split had
    already been inspected, so it is not used to select or confirm anything here.
  * Synthetic datasets are regenerated in memory with other seeds. Candidates are compared on
    DEV_SEEDS; HOLDOUT_SEEDS are only for confirmation.
  * Per seed: chronological 60/20/20 split, fit on train, threshold = max F1 on validation,
    metrics on test. Counts are pooled over seeds.
  * "familiar_ip" stress variant: single-source guessing attacks in the test period are moved to
    the victim's own office IP (e.g. malware on the workstation). The generator never does this,
    which would otherwise flatter any candidate that relies on IP familiarity.

Limits: seeds vary benign activity and timing jitter, but the attack schedule and victims are
fixed by the generator, so seeds are not independent samples of attacks. All data is synthetic.

Usage: python -m evaluation.scripts.experiment_false_positives
"""

from __future__ import annotations

import json
import random
import tempfile
from pathlib import Path

import numpy as np
import pandas as pd

from app.core.config import PROJECT_ROOT, get_settings
from app.ml import model as model_module
from app.ml.features import FEATURE_NAMES, build_windows
from app.ml.model import AnomalyModel, chronological_split
from app.ml.training import _best_f1_threshold, load_events
from scripts import generate_synthetic_data as gen

OUT = PROJECT_ROOT / "evaluation" / "results" / "ml_false_positive_experiment.json"
DEV_SEEDS = list(range(1, 11))
HOLDOUT_SEEDS = list(range(101, 121))
MAX_TYPO_FAILURES = 2
TRIAGE = {"low_priority_mistyped_password": {"enabled": True, "max_failures": MAX_TYPO_FAILURES}}
COLS = ["timestamp", "user", "src_ip", "host", "event_type", "outcome", "auth_method", "label", "scenario"]
EXTRA = ["n_failures_unfamiliar_ip", "n_unresolved_failures"]


def synthetic_rows(seed: int) -> tuple[list[dict], dict[str, str]]:
    rng = random.Random(seed)
    g = gen.Gen(rng)
    users = gen.make_users(rng)
    gen.benign_activity(g, users)
    gen.inject_attacks(g, users)
    g.auth.sort(key=lambda r: (r["timestamp"], r["user"], r["outcome"]))
    return g.auth, {u.name: u.office_ip for u in users}


def add_extra(windows: pd.DataFrame, events: pd.DataFrame) -> pd.DataFrame:
    """Candidate features (use only past and current window data)."""
    ev = events.set_index("event_id")[["outcome", "src_ip", "event_type"]].to_dict("index")
    out = windows.sort_values(["user", "window_start"]).copy()
    rows, known, current = [], set(), None
    for r in out.itertuples():
        if r.user != current:
            current, known = r.user, set()
        seq = [ev[e] for e in r.event_ids]
        fails = [e for e in seq if e["outcome"] == "failure"]
        logins = [e for e in seq if e["event_type"] != "logout"]
        trailing = 0
        for e in reversed(logins):
            if e["outcome"] != "failure":
                break
            trailing += 1
        rows.append({
            "n_failures_unfamiliar_ip": sum(e["src_ip"] not in known for e in fails),
            "n_unresolved_failures": trailing,
        })
        known |= {e["src_ip"] for e in seq if e["outcome"] == "success"}
    out = pd.concat([out, pd.DataFrame(rows, index=out.index)], axis=1)
    out["typo_recovery"] = AnomalyModel.low_priority(out, TRIAGE)
    return out


def prepare(rows: list[dict], settings) -> tuple:
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "auth.csv"
        gen.write_csv(path, rows, COLS)
        events, scen, _ = load_events(path, settings)
    return (*chronological_split(add_extra(build_windows(events), events))[:3], scen)


def fit(train: pd.DataFrame, names: list[str]):
    """Train with the production class, optionally with extra features."""
    old = model_module.FEATURE_NAMES
    model_module.FEATURE_NAMES = names
    try:
        m = AnomalyModel.train(train)
    finally:
        model_module.FEATURE_NAMES = old
    return lambda w: -m.model.score_samples(m.scaler.transform(w[names].to_numpy(float)))


def counts(y, pred) -> np.ndarray:
    y = np.asarray(y).astype(bool)
    return np.array([(y & pred).sum(), (~y & pred).sum(), (y & ~pred).sum(), (~y & ~pred).sum()])


def run_seed(seed: int, settings) -> dict:
    rows, office = synthetic_rows(seed)
    train, val, test, scen = prepare(rows, settings)
    cut = test["window_start"].min().strftime("%Y-%m-%dT%H:%M:%SZ")
    moved = {"brute_force", "brute_force_success", "low_and_slow_bruteforce"}
    stressed_rows = [{**r, "src_ip": office[r["user"]]} if r["scenario"] in moved and r["timestamp"] >= cut else r
                     for r in rows]
    _, _, stress, _ = prepare(stressed_rows, settings)

    base = fit(train, FEATURE_NAMES)
    extra = fit(train, FEATURE_NAMES + EXTRA)
    yval, hv = val["label"].values, AnomalyModel.has_history(val)
    gate = lambda w: ~w["typo_recovery"].to_numpy(bool)  # noqa: E731
    everything = lambda w: np.ones(len(w), bool)  # noqa: E731

    def tuned(score, keep) -> float:
        mask = hv & keep(val)
        return _best_f1_threshold(yval[mask], score(val)[mask])[0]

    thr = tuned(base, everything)
    candidates = {
        "baseline": (base, thr, everything),
        "A_typo_gate_same_threshold": (base, thr, gate),
        "B_typo_gate_retuned_threshold": (base, tuned(base, gate), gate),
        "C_two_extra_features": (extra, tuned(extra, everything), everything),
        "D_extra_features_and_gate": (extra, tuned(extra, gate), gate),
    }
    out = {}
    for name, (score, t, keep) in candidates.items():
        out[name] = {}
        for variant, w in {"standard": test, "familiar_ip": stress}.items():
            pred = (score(w) >= t) & AnomalyModel.has_history(w) & keep(w)
            out[name][variant] = counts(w["label"], pred)
            if variant == "standard":
                fp = w[pred & (w["label"].values == 0)]
                out[name]["fp_typo"] = int(fp["typo_recovery"].sum())
    return out


def summarise(runs: list[dict]) -> dict:
    res = {}
    for name in runs[0]:
        res[name] = {}
        for variant in ("standard", "familiar_ip"):
            per = np.array([r[name][variant] for r in runs])
            tp, fp, fn, tn = (int(x) for x in per.sum(axis=0))
            p, r = tp / (tp + fp), tp / (tp + fn)
            sp = per[:, 0] / np.maximum(per[:, 0] + per[:, 1], 1)
            sr = per[:, 0] / (per[:, 0] + per[:, 2])
            res[name][variant] = {
                "precision": round(p, 4), "recall": round(r, 4), "f1": round(2 * p * r / (p + r), 4),
                "fpr": round(fp / (fp + tn), 5), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
                "per_seed_precision_mean_std": [round(float(sp.mean()), 4), round(float(sp.std()), 4)],
                "per_seed_recall_mean_std": [round(float(sr.mean()), 4), round(float(sr.std()), 4)]}
        res[name]["standard"]["fp_that_are_typo_recoveries"] = sum(r[name]["fp_typo"] for r in runs)
    return res


def main() -> None:
    settings = get_settings()
    result = {
        "status": "offline experiment; the typo gate is deployed as a low-priority mark, not as suppression", "synthetic": True,
        "typo_recovery_definition": f"1-{MAX_TYPO_FAILURES} failures, last login attempt succeeded, and every source "
                                    "IP had an earlier successful login for the account",
        "extra_features": EXTRA, "dev_seeds": DEV_SEEDS, "holdout_seeds": HOLDOUT_SEEDS,
        "dev": summarise([run_seed(s, settings) for s in DEV_SEEDS]),
    }
    result["holdout"] = summarise([run_seed(s, settings) for s in HOLDOUT_SEEDS])
    OUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    for part in ("dev", "holdout"):
        for name, v in result[part].items():
            for variant, m in v.items():
                print(f"{part:8}{name:32}{variant:12}P {m['precision']:.3f} R {m['recall']:.3f} F1 {m['f1']:.3f} "
                      f"TP {m['tp']} FP {m['fp']} FN {m['fn']}")


if __name__ == "__main__":
    main()

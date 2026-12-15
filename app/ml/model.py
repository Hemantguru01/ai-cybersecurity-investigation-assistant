"""Isolation Forest anomaly model: training, persistence, scoring and explanation."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from app.core.utils import make_id, stable_hash, utcnow
from app.ml.features import FEATURE_NAMES, MIN_HISTORY_WINDOWS
from app.schemas.detection import AnomalyAssessment

MODEL_NAME = "isolation_forest"
LIMITATIONS = (
    "Anomaly scores measure how unusual an account-hour window is relative to the training data; "
    "they are NOT probabilities of attack and do not establish malicious intent. The model was trained "
    "on SYNTHETIC data, so scores on real logs are uncalibrated. Rare-but-legitimate behaviour (travel, "
    "shift changes, new staff, batch jobs) will also score high. Feature deviations shown are a heuristic "
    "z-score comparison against training data, not an exact model attribution."
)
DEFAULT_PARAMS = {"n_estimators": 300, "max_samples": "auto", "contamination": "auto", "random_state": 42}


@dataclass
class AnomalyModel:
    model: IsolationForest
    scaler: StandardScaler
    threshold: float
    metadata: dict[str, Any]

    # -------------------------------------------------------------- training
    @classmethod
    def train(cls, train_windows: pd.DataFrame, params: dict | None = None,
              threshold: float | None = None, extra_metadata: dict | None = None) -> "AnomalyModel":
        params = {**DEFAULT_PARAMS, **(params or {})}
        X = train_windows[FEATURE_NAMES].to_numpy(dtype=float)
        scaler = StandardScaler().fit(X)
        model = IsolationForest(**params).fit(scaler.transform(X))
        train_scores = -model.score_samples(scaler.transform(X))
        if threshold is None:
            threshold = float(np.quantile(train_scores, 0.99))
        data_hash = stable_hash(X.round(6).tolist(), length=12)
        version = f"if-{data_hash}-{stable_hash(params, length=6)}"
        meta = {
            "model_name": MODEL_NAME,
            "model_version": version,
            "params": params,
            "features": FEATURE_NAMES,
            "train_rows": int(len(X)),
            "train_data_hash": data_hash,
            "train_feature_mean": scaler.mean_.tolist(),
            "train_feature_std": np.sqrt(scaler.var_).tolist(),
            "train_score_quantiles": {q: float(np.quantile(train_scores, float(q)))
                                      for q in ("0.5", "0.9", "0.95", "0.99", "0.995", "0.999")},
            "threshold": float(threshold),
            "min_history_windows": MIN_HISTORY_WINDOWS,
            "sklearn_version": sklearn.__version__,
            "trained_at": utcnow().isoformat(),
            "limitations": LIMITATIONS,
            **(extra_metadata or {}),
        }
        return cls(model=model, scaler=scaler, threshold=float(threshold), metadata=meta)

    def set_threshold(self, threshold: float, how: str) -> None:
        self.threshold = float(threshold)
        self.metadata["threshold"] = float(threshold)
        self.metadata["threshold_selection"] = how

    # ----------------------------------------------------------- persistence
    def save(self, directory: str | Path) -> Path:
        d = Path(directory)
        d.mkdir(parents=True, exist_ok=True)
        joblib.dump({"model": self.model, "scaler": self.scaler}, d / "model.joblib")
        with open(d / "metadata.json", "w", encoding="utf-8") as fh:
            json.dump(self.metadata, fh, indent=2)
        return d

    @classmethod
    def load(cls, directory: str | Path) -> "AnomalyModel":
        d = Path(directory)
        obj = joblib.load(d / "model.joblib")
        with open(d / "metadata.json", encoding="utf-8") as fh:
            meta = json.load(fh)
        return cls(model=obj["model"], scaler=obj["scaler"], threshold=float(meta["threshold"]), metadata=meta)

    @staticmethod
    def exists(directory: str | Path) -> bool:
        d = Path(directory)
        return (d / "model.joblib").exists() and (d / "metadata.json").exists()

    # --------------------------------------------------------------- scoring
    def score(self, windows: pd.DataFrame) -> np.ndarray:
        if windows.empty:
            return np.array([])
        X = self.scaler.transform(windows[FEATURE_NAMES].to_numpy(dtype=float))
        return -self.model.score_samples(X)

    @staticmethod
    def has_history(windows: pd.DataFrame) -> np.ndarray:
        """Accounts with fewer than MIN_HISTORY_WINDOWS earlier active hours are never flagged:
        their history features are neutral placeholders (cold start)."""
        return windows["log_history_windows"].to_numpy(dtype=float) >= np.log1p(MIN_HISTORY_WINDOWS) - 1e-9

    def flags(self, windows: pd.DataFrame, scores: np.ndarray | None = None,
              threshold: float | None = None) -> np.ndarray:
        scores = self.score(windows) if scores is None else scores
        thr = self.threshold if threshold is None else threshold
        return (scores >= thr) & self.has_history(windows)

    @staticmethod
    def low_priority(windows: pd.DataFrame, triage: dict[str, Any] | None) -> np.ndarray:
        """Windows that look like a mistyped password: 1..max_failures failures, then a successful login,
        all from addresses the account already used successfully. See docs/ML.md for the risks."""
        cfg = (triage or {}).get("low_priority_mistyped_password") or {}
        if not cfg.get("enabled"):
            return np.zeros(len(windows), dtype=bool)
        return (windows["n_failures"].between(1, int(cfg["max_failures"]))
                & windows["recovered_from_familiar_source"].astype(bool)).to_numpy()

    def explain(self, row: pd.Series, top_n: int = 4) -> list[dict[str, Any]]:
        mean = np.array(self.metadata["train_feature_mean"])
        std = np.array(self.metadata["train_feature_std"])
        vals = row[FEATURE_NAMES].to_numpy(dtype=float)
        z = (vals - mean) / np.where(std > 1e-9, std, 1.0)
        order = np.argsort(-np.abs(z))[:top_n]
        return [{"feature": FEATURE_NAMES[i], "value": round(float(vals[i]), 4),
                 "training_mean": round(float(mean[i]), 4), "z_score": round(float(z[i]), 2)} for i in order]

    def assess(self, windows: pd.DataFrame, triage: dict[str, Any] | None = None) -> list[AnomalyAssessment]:
        scores = self.score(windows)
        flags = self.flags(windows, scores)
        hist = self.has_history(windows)
        low = flags & self.low_priority(windows, triage)
        now = utcnow()
        out = []
        version = self.metadata["model_version"]
        for (_, row), s, flag, h, lp in zip(windows.iterrows(), scores, flags, hist, low, strict=True):
            ws = pd.Timestamp(row["window_start"]).to_pydatetime()
            out.append(AnomalyAssessment(
                assessment_id=make_id("anm", version, row["user"], ws.isoformat()),
                model_name=MODEL_NAME,
                model_version=version,
                entity=row["user"],
                window_start=ws,
                window_end=pd.Timestamp(row["window_end"]).to_pydatetime(),
                anomaly_score=round(float(s), 6),
                threshold=round(self.threshold, 6),
                is_anomalous=bool(flag),
                priority="low" if lp else "normal",
                priority_reason=(f"Looks like a mistyped password: {int(row['n_failures'])} failure(s) followed by a "
                                 "successful login, all from addresses this account already used. An attacker using a "
                                 "familiar address would look the same.") if lp else None,
                features={f: round(float(row[f]), 6) for f in FEATURE_NAMES},
                top_features=self.explain(row),
                event_ids=list(row["event_ids"]),
                limitations=LIMITATIONS if h else
                "Insufficient account history (cold start): window is not flagged regardless of score. "
                + LIMITATIONS,
                created_at=now,
            ))
        return out


def chronological_split(windows: pd.DataFrame, train_frac: float = 0.6, val_frac: float = 0.2):
    """Split by window start time (no shuffling) to avoid temporal leakage."""
    w = windows.sort_values("window_start").reset_index(drop=True)
    t0, t1 = w["window_start"].min(), w["window_start"].max()
    span = t1 - t0
    c1 = t0 + span * train_frac
    c2 = t0 + span * (train_frac + val_frac)
    train = w[w["window_start"] < c1]
    val = w[(w["window_start"] >= c1) & (w["window_start"] < c2)]
    test = w[w["window_start"] >= c2]
    return train, val, test, {"train_end": c1.isoformat(), "val_end": c2.isoformat(),
                              "data_start": t0.isoformat(), "data_end": t1.isoformat()}

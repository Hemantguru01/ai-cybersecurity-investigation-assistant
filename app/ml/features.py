"""Behavioural feature engineering for anomaly detection.

Unit of analysis: one (account, clock-hour) window of authentication events.
All "history" features use only windows strictly earlier than the current one,
so no future information leaks into a window's features. Definitions are
documented in docs/ML.md.
"""

from __future__ import annotations

import math

import numpy as np
import pandas as pd

WINDOW = "60min"
MIN_HISTORY_WINDOWS = 5

FEATURES: dict[str, str] = {
    "n_events": "Authentication events in the window",
    "n_failures": "Failed authentication events in the window",
    "failure_ratio": "n_failures / n_events",
    "n_distinct_src_ips": "Distinct source IPs in the window",
    "n_unfamiliar_src_ips": "Source IPs never seen in an earlier SUCCESSFUL login for this account",
    "n_distinct_hosts": "Distinct hosts in the window",
    "max_failure_streak": "Longest run of consecutive failures in the window",
    "log_min_interarrival_s": "log1p of the smallest gap (seconds) between consecutive events (window of 1 event -> log1p(3600))",
    "hour_sin": "sin(2*pi*hour/24) of the window start (UTC)",
    "hour_cos": "cos(2*pi*hour/24) of the window start (UTC)",
    "is_weekend": "1 if the window starts on Saturday/Sunday (UTC)",
    "hour_familiarity": "Share of the account's earlier active windows within +/-1h of this hour (0.5 if < 5 earlier windows)",
    "volume_vs_history": "n_events / median n_events of the account's earlier windows (1.0 if < 5 earlier windows)",
    "log_history_windows": "log1p(number of earlier active windows for the account)",
}
FEATURE_NAMES = list(FEATURES)


def recovered_from_familiar_source(window: pd.DataFrame, familiar_ips: set[str]) -> bool:
    """True if the last login attempt succeeded and EVERY event came from an address with an earlier
    successful login for this account. Missing addresses count as unfamiliar."""
    logins = window[window["event_type"] != "logout"]
    return bool(len(logins) and logins["outcome"].iloc[-1] == "success" and window["src_ip"].isin(familiar_ips).all())


def build_windows(events: pd.DataFrame) -> pd.DataFrame:
    """Return one row per (user, window) with features, evidence event IDs and an
    optional label column (1 if any event in the window is labelled malicious)."""
    auth = events[(events["event_category"] == "authentication") & events["user"].notna()].copy()
    if auth.empty:
        return pd.DataFrame(columns=["user", "window_start", "window_end", "event_ids", *FEATURE_NAMES, "label"])
    auth = auth.sort_values(["timestamp", "event_id"])
    auth["window_start"] = auth["timestamp"].dt.floor(WINDOW)
    has_labels = "label" in auth.columns and auth["label"].notna().any()

    rows = []
    for user, ugrp in auth.groupby("user", sort=True):
        familiar_ips: set[str] = set()
        hist_hours: list[int] = []
        hist_counts: list[int] = []
        for ws, w in ugrp.groupby("window_start", sort=True):
            n = len(w)
            outcomes = w["outcome"].tolist()
            n_fail = sum(o == "failure" for o in outcomes)
            streak = best = 0
            for o in outcomes:
                streak = streak + 1 if o == "failure" else 0
                best = max(best, streak)
            ts = w["timestamp"].values.astype("datetime64[s]").astype(np.int64)
            min_gap = float(np.min(np.diff(ts))) if n > 1 else 3600.0
            ips = set(w["src_ip"].dropna())
            hour = ws.hour
            if len(hist_hours) >= MIN_HISTORY_WINDOWS:
                near = sum(min(abs(hour - h), 24 - abs(hour - h)) <= 1 for h in hist_hours)
                fam = near / len(hist_hours)
                med = float(np.median(hist_counts))
                vol = n / med if med > 0 else float(n)
            else:
                fam, vol = 0.5, 1.0
            row = {
                "user": user,
                "window_start": ws,
                "window_end": ws + pd.Timedelta(WINDOW),
                "event_ids": w["event_id"].tolist(),
                "n_events": n,
                "n_failures": n_fail,
                "failure_ratio": n_fail / n,
                "n_distinct_src_ips": len(ips),
                "n_unfamiliar_src_ips": len(ips - familiar_ips),
                "n_distinct_hosts": w["host"].nunique(dropna=True),
                "max_failure_streak": best,
                "log_min_interarrival_s": math.log1p(max(min_gap, 0.0)),
                "hour_sin": math.sin(2 * math.pi * hour / 24),
                "hour_cos": math.cos(2 * math.pi * hour / 24),
                "is_weekend": int(ws.dayofweek >= 5),
                "hour_familiarity": fam,
                "volume_vs_history": vol,
                "log_history_windows": math.log1p(len(hist_hours)),
                # triage input, not a model feature
                "recovered_from_familiar_source": recovered_from_familiar_source(w, familiar_ips),
            }
            if has_labels:
                row["label"] = int((w["label"] == "malicious").any())
            rows.append(row)
            # update history AFTER computing features (no leakage of the current window)
            hist_hours.append(hour)
            hist_counts.append(n)
            familiar_ips.update(w.loc[w["outcome"] == "success", "src_ip"].dropna())
    out = pd.DataFrame(rows).sort_values(["window_start", "user"]).reset_index(drop=True)
    if not has_labels:
        out["label"] = np.nan
    return out

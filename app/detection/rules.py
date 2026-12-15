"""Explainable rule-based detection over normalized events.

Each rule is a small deterministic function of the event DataFrame and its
configuration (config/detection_rules.yaml). Alert IDs are a hash of the rule ID
and the evidence event IDs, so re-running detection is idempotent.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Callable

import numpy as np
import pandas as pd

from app.core.utils import make_id, utcnow
from app.schemas.detection import Alert

MAX_EVIDENCE_IDS = 1000


def _clusters(times: np.ndarray, gap: np.timedelta64) -> list[tuple[int, int]]:
    """Split a sorted time array into maximal runs whose consecutive gaps are <= gap."""
    if len(times) == 0:
        return []
    breaks = np.where(np.diff(times) > gap)[0]
    starts = np.concatenate(([0], breaks + 1))
    ends = np.concatenate((breaks + 1, [len(times)]))
    return list(zip(starts.tolist(), ends.tolist()))


def _max_in_window(times: np.ndarray, window: np.timedelta64) -> tuple[int, int, int]:
    """Max number of events inside any window of length `window`. Returns (count, i, j)."""
    best, bi, bj, i = 0, 0, 0, 0
    for j in range(len(times)):
        while times[j] - times[i] > window:
            i += 1
        if j - i + 1 > best:
            best, bi, bj = j - i + 1, i, j
    return best, bi, bj


def _max_distinct_in_window(times: np.ndarray, keys: list, window: np.timedelta64) -> tuple[int, int, int]:
    """Max number of distinct keys inside any window. Returns (distinct, i, j)."""
    counter: Counter = Counter()
    best, bi, bj, i = 0, 0, 0, 0
    for j in range(len(times)):
        counter[keys[j]] += 1
        while times[j] - times[i] > window:
            counter[keys[i]] -= 1
            if counter[keys[i]] == 0:
                del counter[keys[i]]
            i += 1
        if len(counter) > best:
            best, bi, bj = len(counter), i, j
    return best, bi, bj


def _ts(x) -> Any:
    return pd.Timestamp(x).to_pydatetime()


class RuleEngine:
    def __init__(self, config: dict):
        self.config = config.get("rules", {})
        self.rules: dict[str, Callable[[pd.DataFrame, dict], list[Alert]]] = {
            "AUTH-001": self.auth_failures,
            "AUTH-002": self.password_spray,
            "AUTH-003": self.multi_ip,
            "AUTH-004": self.unusual_time,
            "AUTH-005": self.success_after_failures,
            "AUTH-006": self.unusual_frequency,
            "NET-001": self.port_scan,
            "SYS-001": self.sensitive_system_event,
        }

    def run(self, events: pd.DataFrame) -> list[Alert]:
        alerts: list[Alert] = []
        if events.empty:
            return alerts
        events = events.sort_values(["timestamp", "event_id"]).reset_index(drop=True)
        for rule_id, fn in self.rules.items():
            cfg = self.config.get(rule_id)
            if not cfg or not cfg.get("enabled", True):
                continue
            alerts.extend(fn(events, cfg))
        alerts.sort(key=lambda a: (a.first_seen, a.rule_id, a.alert_id))
        return alerts

    # ------------------------------------------------------------------ helpers
    def _alert(self, rule_id: str, cfg: dict, severity: str, title: str, explanation: str,
               ev: pd.DataFrame, entities: dict, observed: dict) -> Alert:
        ids = ev["event_id"].tolist()
        truncated = len(ids) > MAX_EVIDENCE_IDS
        if truncated:
            observed = {**observed, "evidence_truncated_to": MAX_EVIDENCE_IDS, "evidence_total": len(ids)}
            ids = ids[:MAX_EVIDENCE_IDS]
        thresholds = {k: v for k, v in cfg.items() if k not in {"name", "rationale", "enabled"}}
        return Alert(
            alert_id=make_id("alr", rule_id, sorted(ids)),
            rule_id=rule_id,
            rule_name=cfg["name"],
            severity=severity,
            title=title,
            rationale=" ".join(str(cfg.get("rationale", "")).split()),
            explanation=explanation,
            event_ids=ids,
            first_seen=_ts(ev["timestamp"].min()),
            last_seen=_ts(ev["timestamp"].max()),
            entities=entities,
            observed=observed,
            rule_config=thresholds,
            created_at=utcnow(),
        )

    @staticmethod
    def _auth(events: pd.DataFrame) -> pd.DataFrame:
        return events[(events["event_category"] == "authentication") & (events["event_type"] == "login")]

    # ------------------------------------------------------------------- rules
    def auth_failures(self, events: pd.DataFrame, cfg: dict) -> list[Alert]:
        fails = self._auth(events)
        fails = fails[fails["outcome"] == "failure"]
        window = np.timedelta64(int(cfg["window_minutes"] * 60), "s")
        out = []
        for user, grp in fails.groupby("user", sort=True):
            times = grp["timestamp"].values
            for s, e in _clusters(times, window):
                count, i, j = _max_in_window(times[s:e], window)
                if count < cfg["threshold"]:
                    continue
                ev = grp.iloc[s:e]
                ips = sorted(ev["src_ip"].dropna().unique().tolist())
                sev = "high" if count >= cfg.get("high_severity_threshold", 10**9) else cfg["severity"]
                out.append(self._alert(
                    "AUTH-001", cfg, sev, f"{len(ev)} failed logins for account '{user}'",
                    f"Account '{user}' had {count} failed logins within {cfg['window_minutes']} minutes "
                    f"(threshold {cfg['threshold']}); the burst contains {len(ev)} failures from "
                    f"{len(ips)} source IP(s): {', '.join(ips[:10]) or 'unknown'}.",
                    ev, {"user": user, "src_ips": ips},
                    {"max_failures_in_window": count, "failures_in_burst": len(ev), "distinct_src_ips": len(ips)},
                ))
        return out

    def password_spray(self, events: pd.DataFrame, cfg: dict) -> list[Alert]:
        fails = self._auth(events)
        fails = fails[(fails["outcome"] == "failure") & fails["src_ip"].notna()]
        window = np.timedelta64(int(cfg["window_minutes"] * 60), "s")
        out = []
        for ip, grp in fails.groupby("src_ip", sort=True):
            times = grp["timestamp"].values
            users = grp["user"].tolist()
            for s, e in _clusters(times, window):
                distinct, i, j = _max_distinct_in_window(times[s:e], users[s:e], window)
                if distinct < cfg["distinct_users_threshold"]:
                    continue
                ev = grp.iloc[s:e]
                accts = sorted(ev["user"].unique().tolist())
                out.append(self._alert(
                    "AUTH-002", cfg, cfg["severity"],
                    f"Source {ip} failed against {len(accts)} accounts",
                    f"Source IP {ip} produced failed logins for {distinct} distinct accounts within "
                    f"{cfg['window_minutes']} minutes (threshold {cfg['distinct_users_threshold']}). "
                    f"Accounts in burst: {', '.join(accts[:15])}{' ...' if len(accts) > 15 else ''}.",
                    ev, {"src_ip": ip, "users": accts},
                    {"max_distinct_users_in_window": distinct, "failures_in_burst": len(ev)},
                ))
        return out

    def multi_ip(self, events: pd.DataFrame, cfg: dict) -> list[Alert]:
        auth = self._auth(events)
        auth = auth[auth["src_ip"].notna()]
        window = np.timedelta64(int(cfg["window_minutes"] * 60), "s")
        out = []
        for user, grp in auth.groupby("user", sort=True):
            times = grp["timestamp"].values
            ips = grp["src_ip"].tolist()
            for s, e in _clusters(times, window):
                if len(set(ips[s:e])) < cfg["distinct_ips_threshold"]:
                    continue
                distinct, i, j = _max_distinct_in_window(times[s:e], ips[s:e], window)
                if distinct < cfg["distinct_ips_threshold"]:
                    continue
                ev = grp.iloc[s + i : s + j + 1]
                uniq = sorted(ev["src_ip"].unique().tolist())
                n_fail = int((ev["outcome"] == "failure").sum())
                out.append(self._alert(
                    "AUTH-003", cfg, cfg["severity"], f"Account '{user}' used from {len(uniq)} source IPs",
                    f"Account '{user}' authenticated from {distinct} distinct source IPs within "
                    f"{cfg['window_minutes']} minutes (threshold {cfg['distinct_ips_threshold']}): "
                    f"{', '.join(uniq[:10])}. {n_fail} of {len(ev)} attempts failed.",
                    ev, {"user": user, "src_ips": uniq},
                    {"distinct_src_ips_in_window": distinct, "attempts": len(ev), "failures": n_fail},
                ))
        return out

    def unusual_time(self, events: pd.DataFrame, cfg: dict) -> list[Alert]:
        succ = self._auth(events)
        succ = succ[succ["outcome"] == "success"]
        baseline_td = pd.Timedelta(days=cfg["baseline_days"])
        tol = cfg["tolerance_hours"]
        out = []
        for user, grp in succ.groupby("user", sort=True):
            times = grp["timestamp"]
            hours = times.dt.hour.values
            ips = grp["src_ip"].tolist()
            for k in range(len(grp)):
                t = times.iloc[k]
                mask = (times < t) & (times >= t - baseline_td)
                n_base = int(mask.sum())
                if n_base < cfg["min_baseline_logins"]:
                    continue
                base_hours = set(hours[mask.values].tolist())
                h = int(hours[k])
                dist = min(min(abs(h - b), 24 - abs(h - b)) for b in base_hours)
                if dist <= tol:
                    continue
                prior_ips = set(ip for ip, m in zip(ips, mask.values) if m and ip)
                new_ip = bool(ips[k]) and ips[k] not in prior_ips
                sev = cfg.get("new_ip_severity", cfg["severity"]) if new_ip else cfg["severity"]
                ev = grp.iloc[k : k + 1]
                out.append(self._alert(
                    "AUTH-004", cfg, sev, f"Login at unusual hour ({h:02d}:00 UTC) for '{user}'",
                    f"Successful login for '{user}' at {t.strftime('%Y-%m-%d %H:%M')} UTC. In the previous "
                    f"{cfg['baseline_days']} days the account had {n_base} successful logins, all at hours "
                    f"{sorted(base_hours)}; this hour is {dist}h from the nearest (tolerance {tol}h). "
                    + (f"Source IP {ips[k]} was not seen for this account in the baseline." if new_ip
                       else "Source IP was seen before for this account."),
                    ev, {"user": user, "src_ips": [ips[k]] if ips[k] else []},
                    {"login_hour_utc": h, "baseline_logins": n_base, "baseline_hours": sorted(base_hours),
                     "hours_from_baseline": dist, "new_source_ip": new_ip},
                ))
        return out

    def success_after_failures(self, events: pd.DataFrame, cfg: dict) -> list[Alert]:
        auth = self._auth(events)
        lookback = pd.Timedelta(minutes=cfg["lookback_minutes"])
        out = []
        for user, grp in auth.groupby("user", sort=True):
            fails = grp[grp["outcome"] == "failure"]
            if len(fails) < cfg["min_failures"]:
                continue
            ftimes = fails["timestamp"]
            last_alert_success = None
            for _, row in grp[grp["outcome"] == "success"].iterrows():
                t = row["timestamp"]
                window_fails = fails[(ftimes < t) & (ftimes >= t - lookback)]
                if last_alert_success is not None:
                    window_fails = window_fails[window_fails["timestamp"] > last_alert_success]
                if len(window_fails) < cfg["min_failures"]:
                    continue
                last_alert_success = t
                ev = pd.concat([window_fails, grp.loc[[row.name]]])
                fail_ips = sorted(window_fails["src_ip"].dropna().unique().tolist())
                same_ip = row["src_ip"] in fail_ips
                earlier = grp[(grp["outcome"] == "success") & (grp["timestamp"] < window_fails["timestamp"].min())]
                familiar = bool(row["src_ip"]) and row["src_ip"] in set(earlier["src_ip"].dropna())
                sev = cfg.get("familiar_ip_severity", cfg["severity"]) if familiar else cfg["severity"]
                out.append(self._alert(
                    "AUTH-005", cfg, sev, f"Successful login for '{user}' after {len(window_fails)} failures",
                    f"Account '{user}' logged in successfully at {t.strftime('%Y-%m-%d %H:%M:%S')} UTC from "
                    f"{row['src_ip']} after {len(window_fails)} failed attempts in the preceding "
                    f"{cfg['lookback_minutes']} minutes (threshold {cfg['min_failures']}). The successful source IP "
                    + ("matches" if same_ip else "differs from") + " the failing source IP(s) and was "
                    + ("previously used in successful logins for this account." if familiar
                       else "not seen in earlier successful logins for this account."),
                    ev, {"user": user, "src_ips": sorted(set(fail_ips) | ({row["src_ip"]} if row["src_ip"] else set()))},
                    {"failures_before_success": len(window_fails), "success_src_ip": row["src_ip"],
                     "success_ip_matches_failures": same_ip, "success_ip_familiar": familiar},
                ))
        return out

    def unusual_frequency(self, events: pd.DataFrame, cfg: dict) -> list[Alert]:
        auth = events[events["event_category"] == "authentication"].copy()
        if auth.empty:
            return []
        auth["bin"] = auth["timestamp"].dt.floor(f"{int(cfg['window_minutes'])}min")
        out = []
        for user, grp in auth.groupby("user", sort=True):
            counts = grp.groupby("bin").size().sort_index()
            for b, c in counts.items():
                if c < cfg["min_events"]:
                    continue
                prior = counts[(counts.index < b) & (counts.index >= b - pd.Timedelta(days=cfg["baseline_days"]))]
                if len(prior) < cfg["min_baseline_windows"]:
                    continue
                mean, std = float(prior.mean()), float(prior.std(ddof=0))
                limit = mean + cfg["k_std"] * std
                if c <= limit:
                    continue
                ev = grp[grp["bin"] == b]
                out.append(self._alert(
                    "AUTH-006", cfg, cfg["severity"], f"{c} auth events in one hour for '{user}'",
                    f"Account '{user}' generated {c} authentication events in the hour starting "
                    f"{b.strftime('%Y-%m-%d %H:%M')} UTC. Its previous {len(prior)} active hours averaged "
                    f"{mean:.1f} (std {std:.1f}); limit = mean + {cfg['k_std']}*std = {limit:.1f} "
                    f"and minimum {cfg['min_events']}.",
                    ev, {"user": user, "src_ips": sorted(ev["src_ip"].dropna().unique().tolist())},
                    {"events_in_window": int(c), "baseline_mean": round(mean, 2), "baseline_std": round(std, 2),
                     "baseline_windows": len(prior), "limit": round(limit, 2)},
                ))
        return out

    def port_scan(self, events: pd.DataFrame, cfg: dict) -> list[Alert]:
        net = events[(events["event_category"] == "network") & events["dst_port"].notna()]
        window = np.timedelta64(int(cfg["window_minutes"] * 60), "s")
        out = []
        for (src, dst), grp in net.groupby(["src_ip", "dst_ip"], sort=True):
            times = grp["timestamp"].values
            ports = grp["dst_port"].astype(int).tolist()
            for s, e in _clusters(times, window):
                if len(set(ports[s:e])) < cfg["distinct_ports_threshold"]:
                    continue
                distinct, i, j = _max_distinct_in_window(times[s:e], ports[s:e], window)
                if distinct < cfg["distinct_ports_threshold"]:
                    continue
                ev = grp.iloc[s:e]
                ps = sorted(set(ev["dst_port"].astype(int).tolist()))
                out.append(self._alert(
                    "NET-001", cfg, cfg["severity"], f"{src} contacted {len(ps)} ports on {dst}",
                    f"Source {src} connected to {distinct} distinct destination ports on {dst} within "
                    f"{cfg['window_minutes']} minutes (threshold {cfg['distinct_ports_threshold']}); port range "
                    f"{ps[0]}-{ps[-1]}.",
                    ev, {"src_ip": src, "dst_ip": dst},
                    {"distinct_ports_in_window": distinct, "connections": len(ev), "port_min": ps[0],
                     "port_max": ps[-1]},
                ))
        return out

    def sensitive_system_event(self, events: pd.DataFrame, cfg: dict) -> list[Alert]:
        types: dict[str, str] = cfg.get("event_types", {})
        sysev = events[(events["event_category"] == "system") & events["event_type"].isin(list(types))]
        out = []
        for _, row in sysev.iterrows():
            ev = sysev.loc[[row.name]]
            et = row["event_type"]
            out.append(self._alert(
                "SYS-001", cfg, types[et], f"{et.replace('_', ' ').capitalize()} on {row['host'] or 'unknown host'}",
                f"System event '{et}' recorded on host {row['host'] or 'unknown'} for account "
                f"'{row['user'] or 'unknown'}' at {row['timestamp'].strftime('%Y-%m-%d %H:%M:%S')} UTC. "
                f"This event type is configured as sensitive (severity {types[et]}).",
                ev, {"user": row["user"], "host": row["host"]}, {"event_type": et},
            ))
        return out

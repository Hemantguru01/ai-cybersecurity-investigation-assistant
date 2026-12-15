"""Deterministic, explainable incident correlation.

Alerts are nodes; an edge is added only when two alerts share an entity (account,
source IP, or host) AND their time spans are within the configured gap for that
entity type. Connected components become incidents. Anomalous ML windows attach
to incidents of the same account that overlap in time; remaining anomalous
windows can form low-severity "ML-only" incidents.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

import pandas as pd

from app.core.utils import make_id, unique, utcnow
from app.schemas.detection import (SEVERITIES, SEVERITY_ORDER, Alert, AnomalyAssessment, Incident)


class _UnionFind:
    def __init__(self, n: int):
        self.p = list(range(n))

    def find(self, x: int) -> int:
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.p[max(ra, rb)] = min(ra, rb)


def _gap_minutes(a_start: datetime, a_end: datetime, b_start: datetime, b_end: datetime) -> float:
    """Minutes between two time spans (0 if they overlap)."""
    if a_start <= b_end and b_start <= a_end:
        return 0.0
    gap = (b_start - a_end) if b_start > a_end else (a_start - b_end)
    return gap.total_seconds() / 60.0


class CorrelationEngine:
    def __init__(self, config: dict):
        self.cfg = config
        self.links = config["links"]
        ign = config.get("ignore_entities", {})
        self.ignore_users = {str(u).lower() for u in ign.get("user", []) or []}
        self.ignore_ips = set(ign.get("src_ip", []) or [])

    # ----------------------------------------------------------------- entities
    def alert_entities(self, a: Alert) -> dict[str, set[str]]:
        """Entities used for LINKING. Spray alerts deliberately link by source IP only,
        not by every targeted account, to avoid merging unrelated account activity."""
        e = a.entities
        users: set[str] = set()
        if e.get("user"):
            users.add(str(e["user"]).lower())
        ips = set(e.get("src_ips") or [])
        if e.get("src_ip"):
            ips.add(e["src_ip"])
        hosts = {e["host"]} if e.get("host") else set()
        return {
            "user": {u for u in users if u not in self.ignore_users},
            "src_ip": {i for i in ips if i and i not in self.ignore_ips},
            "host": hosts,
        }

    def _link_reason(self, a: Alert, b: Alert, ea: dict, eb: dict) -> str | None:
        gap = _gap_minutes(a.first_seen, a.last_seen, b.first_seen, b.last_seen)
        users = ea["user"] & eb["user"]
        ips = ea["src_ip"] & eb["src_ip"]
        hosts = ea["host"] & eb["host"]
        L = self.links
        if users and ips and gap <= L["same_user_and_src_ip_max_gap_minutes"]:
            return (f"{a.alert_id} ({a.rule_id}) and {b.alert_id} ({b.rule_id}) share account "
                    f"{sorted(users)} and source IP {sorted(ips)}; gap {gap:.0f} min "
                    f"<= {L['same_user_and_src_ip_max_gap_minutes']} min")
        if users and gap <= L["same_user_max_gap_minutes"]:
            return (f"{a.alert_id} ({a.rule_id}) and {b.alert_id} ({b.rule_id}) share account "
                    f"{sorted(users)}; gap {gap:.0f} min <= {L['same_user_max_gap_minutes']} min")
        if ips and gap <= L["same_src_ip_max_gap_minutes"]:
            return (f"{a.alert_id} ({a.rule_id}) and {b.alert_id} ({b.rule_id}) share source IP "
                    f"{sorted(ips)}; gap {gap:.0f} min <= {L['same_src_ip_max_gap_minutes']} min")
        if hosts and gap <= L["same_host_max_gap_minutes"]:
            return (f"{a.alert_id} ({a.rule_id}) and {b.alert_id} ({b.rule_id}) share host "
                    f"{sorted(hosts)}; gap {gap:.0f} min <= {L['same_host_max_gap_minutes']} min")
        return None

    # ------------------------------------------------------------------ severity
    def _severity(self, alerts: list[Alert], ml_corroborated: bool, ml_only: bool) -> tuple[str, list[str]]:
        scfg = self.cfg["severity"]
        if ml_only:
            return "low", ["ML-only incident: no rule-based alert corroborates the anomaly, so severity is low."]
        base = max(alerts, key=lambda a: SEVERITY_ORDER[a.severity]).severity
        reasons = [f"Base severity '{base}' = highest alert severity "
                   f"({', '.join(sorted({f'{a.rule_id}:{a.severity}' for a in alerts}))})."]
        level = SEVERITY_ORDER[base]
        cap = SEVERITY_ORDER[scfg["max_escalated_severity"]]
        rules = sorted({a.rule_id for a in alerts})
        if len(rules) >= scfg["escalate_if_distinct_rules_at_least"] and level < cap:
            level += 1
            reasons.append(f"+1 level: {len(rules)} distinct rules fired ({', '.join(rules)}), "
                           f">= {scfg['escalate_if_distinct_rules_at_least']}.")
        if ml_corroborated and scfg.get("escalate_if_ml_corroborates") and level < cap:
            level += 1
            reasons.append("+1 level: an anomalous ML window for the same account overlaps the incident.")
        crit = scfg.get("critical_if")
        if crit:
            has_all = all(r in rules for r in crit["all_of_rules"])
            min_sys = SEVERITY_ORDER[crit.get("require_sys_severity_at_least", "low")]
            any_hit = [r for r in crit["any_of_rules"] if r in rules and (
                r != "SYS-001" or any(a.rule_id == "SYS-001" and SEVERITY_ORDER[a.severity] >= min_sys
                                      for a in alerts))]
            if has_all and any_hit:
                reasons.append(f"Set to 'critical': {', '.join(crit['all_of_rules'])} (success after repeated "
                               f"failures) is followed or accompanied by {', '.join(any_hit)}.")
                return "critical", reasons
        sev = SEVERITIES[min(level, 3)]
        reasons.append(f"Final severity '{sev}' under the configured criteria. Severity reflects the "
                       f"configured criteria, not a confirmed compromise.")
        return sev, reasons

    # --------------------------------------------------------------- correlate
    def follow_on_events(self, alerts: list[Alert], events: pd.DataFrame | None) -> dict[str, pd.DataFrame]:
        """For AUTH-005 alerts whose successful source IP was unfamiliar, collect later auth events of
        the same account from the same IP within the configured window."""
        cfg = self.cfg.get("follow_on", {})
        out: dict[str, pd.DataFrame] = {}
        if not cfg.get("enabled") or events is None or events.empty:
            return out
        auth = events[events["event_category"] == "authentication"]
        horizon = pd.Timedelta(hours=cfg["window_hours"])
        for a in alerts:
            if a.rule_id != "AUTH-005" or a.observed.get("success_ip_familiar", True):
                continue
            ip, user = a.observed.get("success_src_ip"), a.entities.get("user")
            if not ip or not user:
                continue
            last = pd.Timestamp(a.last_seen)
            sel = auth[(auth["user"] == user) & (auth["src_ip"] == ip) & (auth["timestamp"] > last)
                       & (auth["timestamp"] <= last + horizon)]
            if not sel.empty:
                out[a.alert_id] = sel
        return out

    def correlate(self, alerts: list[Alert], assessments: list[AnomalyAssessment],
                  events: pd.DataFrame | None = None, standalone_threshold: float | None = None) -> list[Incident]:
        alerts = sorted(alerts, key=lambda a: (a.first_seen, a.alert_id))
        ents = [self.alert_entities(a) for a in alerts]
        uf = _UnionFind(len(alerts))
        reasons: dict[int, list[str]] = {}
        for i in range(len(alerts)):
            for j in range(i + 1, len(alerts)):
                r = self._link_reason(alerts[i], alerts[j], ents[i], ents[j])
                if r:
                    reasons.setdefault(i, []).append(r)
                    reasons.setdefault(j, []).append(r)
                    uf.union(i, j)
        # Follow-on activity linking (event sequence: success-after-failures -> later activity)
        follow = self.follow_on_events(alerts, events)
        follow_ids: dict[int, list[str]] = {}
        gap_user = timedelta(minutes=self.links["same_user_max_gap_minutes"])
        index = {a.alert_id: k for k, a in enumerate(alerts)}
        for aid, fe in follow.items():
            i = index[aid]
            follow_ids[i] = fe["event_id"].tolist()
            user = alerts[i].entities.get("user")
            ip = alerts[i].observed.get("success_src_ip")
            reasons.setdefault(i, []).append(
                f"{len(fe)} later authentication event(s) for account '{user}' from {ip} (not previously used "
                f"successfully by this account) within {self.cfg['follow_on']['window_hours']} h after "
                f"{aid} (AUTH-005) are included as follow-on activity.")
            times = [t.to_pydatetime() for t in fe["timestamp"]]
            for j, b in enumerate(alerts):
                if j == i or user not in ents[j]["user"]:
                    continue
                near = [t for t in times if b.first_seen - gap_user <= t <= b.last_seen + gap_user]
                if near:
                    r = (f"{b.alert_id} ({b.rule_id}) for account '{user}' is within "
                         f"{self.links['same_user_max_gap_minutes']} min of follow-on activity "
                         f"({near[0]:%Y-%m-%d %H:%M} UTC) of {aid}.")
                    reasons.setdefault(i, []).append(r)
                    reasons.setdefault(j, []).append(r)
                    uf.union(i, j)
        groups: dict[int, list[int]] = {}
        for i in range(len(alerts)):
            groups.setdefault(uf.find(i), []).append(i)

        anomalous = sorted([a for a in assessments if a.is_anomalous], key=lambda a: (a.window_start, a.entity))
        attach = timedelta(minutes=self.cfg["anomaly"]["attach_window_minutes"])
        used_assessments: set[str] = set()
        now = utcnow()
        incidents: list[Incident] = []

        for members in groups.values():
            group = [alerts[i] for i in members]
            users = sorted({u for i in members for u in ents[i]["user"]})
            extra_ids = unique(e for i in members for e in follow_ids.get(i, []))
            extra_times = [t.to_pydatetime() for i in members if i in follow_ids
                           for t in follow[alerts[i].alert_id]["timestamp"]]
            first = min([a.first_seen for a in group] + extra_times)
            last = max([a.last_seen for a in group] + extra_times)
            attached = [an for an in anomalous if an.entity in users
                        and an.window_end >= first - attach and an.window_start <= last + attach]
            used_assessments.update(an.assessment_id for an in attached)
            link_reasons = unique(r for i in members for r in reasons.get(i, []))
            corr = (link_reasons if link_reasons else
                    [f"Single alert {group[0].alert_id} ({group[0].rule_id}); no other alert shares an entity "
                     f"within the configured time gaps."])
            for an in attached:
                corr.append(f"ML window {an.assessment_id} (account '{an.entity}', "
                            f"{an.window_start:%Y-%m-%d %H:%M} UTC, score {an.anomaly_score:.3f} >= threshold "
                            f"{an.threshold:.3f}) attached: same account within "
                            f"{self.cfg['anomaly']['attach_window_minutes']} min of the incident."
                            + (" Low priority, so it does not raise severity." if an.priority == "low" else ""))
            sev, sev_reasons = self._severity(group, any(an.priority != "low" for an in attached), ml_only=False)
            incidents.append(self._make(group, attached, corr, sev, sev_reasons, now, extra_ids, first, last))

        if self.cfg["anomaly"].get("create_incidents_from_anomalies", True):
            gap = timedelta(minutes=self.cfg["anomaly"]["group_gap_minutes"])
            rest = [a for a in anomalous if a.assessment_id not in used_assessments
                    and (standalone_threshold is None or a.anomaly_score >= standalone_threshold)]
            by_user: dict[str, list[AnomalyAssessment]] = {}
            for a in rest:
                by_user.setdefault(a.entity, []).append(a)
            for user, items in sorted(by_user.items()):
                cluster: list[AnomalyAssessment] = []
                for a in items + [None]:  # sentinel flushes the last cluster
                    if a is not None and (not cluster or a.window_start - cluster[-1].window_end <= gap):
                        cluster.append(a)
                        continue
                    if cluster:
                        corr = [f"ML-only incident: {len(cluster)} anomalous window(s) for account '{user}', "
                                f"each within {self.cfg['anomaly']['group_gap_minutes']} min of the previous; "
                                f"no rule-based alert shares this account and time range."]
                        if standalone_threshold is not None:
                            corr.append(f"Each window scored >= {standalone_threshold:.3f} (training-score quantile "
                                        f"{self.cfg['anomaly'].get('standalone_score_quantile')}), the stricter "
                                        f"threshold required for uncorroborated ML findings.")
                        n_low = sum(an.priority == "low" for an in cluster)
                        if n_low:
                            corr.append(f"{n_low} of {len(cluster)} window(s) are low priority: they look like a "
                                        f"mistyped password from a familiar address.")
                        sev, sev_reasons = self._severity([], False, ml_only=True)
                        incidents.append(self._make([], cluster, corr, sev, sev_reasons, now))
                    cluster = [a] if a is not None else []
        incidents.sort(key=lambda i: (i.first_seen, i.incident_id))
        return incidents

    def _make(self, group: list[Alert], anomalies: list[AnomalyAssessment], corr: list[str], sev: str,
              sev_reasons: list[str], now: datetime, extra_event_ids: list[str] | None = None,
              first: datetime | None = None, last: datetime | None = None) -> Incident:
        alert_ids = sorted(a.alert_id for a in group)
        assessment_ids = sorted(a.assessment_id for a in anomalies)
        event_ids = unique([e for a in group for e in a.event_ids] + list(extra_event_ids or [])
                           + [e for an in anomalies for e in an.event_ids])
        entities: dict[str, Any] = {"users": set(), "src_ips": set(), "hosts": set(), "dst_ips": set()}
        for a in group:
            e = a.entities
            if e.get("user"):
                entities["users"].add(e["user"])
            entities["users"].update(e.get("users") or [])
            entities["src_ips"].update(e.get("src_ips") or [])
            if e.get("src_ip"):
                entities["src_ips"].add(e["src_ip"])
            if e.get("host"):
                entities["hosts"].add(e["host"])
            if e.get("dst_ip"):
                entities["dst_ips"].add(e["dst_ip"])
        for an in anomalies:
            entities["users"].add(an.entity)
        entities = {k: sorted(v) for k, v in entities.items() if v}
        times = [a.first_seen for a in group] + [an.window_start for an in anomalies] + ([first] if first else [])
        ends = [a.last_seen for a in group] + [an.window_end for an in anomalies] + ([last] if last else [])
        rule_ids = sorted({a.rule_id for a in group})
        subject = ", ".join(entities.get("users", [])[:3] or entities.get("src_ips", [])[:2]
                            or entities.get("hosts", [])[:2]) or "unknown entity"
        if group:
            kind = "Suspicious authentication activity" if all(r.startswith("AUTH") for r in rule_ids) else \
                   "Suspicious activity"
            title = f"{kind} involving {subject} ({', '.join(rule_ids)})"
        else:
            title = f"Anomalous authentication behaviour for {subject} (ML only)"
        key = alert_ids if alert_ids else assessment_ids
        return Incident(
            incident_id=make_id("inc", key, length=12),
            title=title,
            severity=sev,
            severity_rationale=sev_reasons,
            correlation_rationale=corr,
            alert_ids=alert_ids,
            assessment_ids=assessment_ids,
            event_ids=event_ids,
            entities=entities,
            first_seen=min(times),
            last_seen=max(ends),
            rule_ids=rule_ids,
            created_at=now,
            updated_at=now,
        )

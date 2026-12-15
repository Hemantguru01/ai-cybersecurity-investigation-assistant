"""Assemble the evidence context for an investigation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.core.utils import to_iso
from app.database.repository import Repository
from app.investigation.mitre import MitreMapper
from app.rag.index import KnowledgeIndex
from app.rag.safety import detect_injection
from app.schemas.detection import Alert, AnomalyAssessment, Incident
from app.schemas.events import NormalizedEvent
from app.schemas.investigation import MitreMapping

MAX_EVENTS_IN_PROMPT = 60
PER_ALERT_EVENTS = 10
MAX_KNOWLEDGE = 12


@dataclass
class InvestigationContext:
    incident: Incident
    alerts: list[Alert]
    assessments: list[AnomalyAssessment]
    events: list[NormalizedEvent]                 # events shown to the analyst/LLM (capped)
    valid_event_ids: set[str]                     # all incident event IDs verified to exist in storage
    knowledge: list[dict[str, Any]]               # retrieved chunks allowed into the context
    excluded_knowledge: list[dict[str, Any]] = field(default_factory=list)
    mitre_candidates: list[MitreMapping] = field(default_factory=list)
    knowledge_available: bool = True
    ml_available: bool = True
    log_injection_event_ids: list[str] = field(default_factory=list)
    stored_events: list[NormalizedEvent] = field(default_factory=list)

    @property
    def valid_alert_ids(self) -> set[str]:
        return {a.alert_id for a in self.alerts}

    @property
    def valid_assessment_ids(self) -> set[str]:
        return {a.assessment_id for a in self.assessments}

    @property
    def valid_citation_ids(self) -> set[str]:
        return {k["chunk_id"] for k in self.knowledge}

    @property
    def known_ips(self) -> set[str]:
        ips = set()
        for e in self.stored_events:
            ips.update(x for x in (e.src_ip, e.dst_ip) if x)
        return ips

    @property
    def known_minutes(self) -> set[str]:
        """Timestamps (to the minute, UTC) that appear in the evidence."""
        out = set()
        for e in self.stored_events:
            out.add(e.timestamp.strftime("%Y-%m-%dT%H:%M"))
        for a in self.alerts:
            out.update({a.first_seen.strftime("%Y-%m-%dT%H:%M"), a.last_seen.strftime("%Y-%m-%dT%H:%M")})
        for an in self.assessments:
            out.update({an.window_start.strftime("%Y-%m-%dT%H:%M"), an.window_end.strftime("%Y-%m-%dT%H:%M")})
        return out

    @property
    def known_dates(self) -> set[str]:
        return {m[:10] for m in self.known_minutes}

    def event_view(self, e: NormalizedEvent) -> dict[str, Any]:
        return {"event_id": e.event_id, "timestamp": to_iso(e.timestamp), "category": e.event_category,
                "type": e.event_type, "outcome": e.outcome, "user": e.user, "src_ip": e.src_ip,
                "dst_ip": e.dst_ip, "dst_port": e.dst_port, "host": e.host, "message": e.message,
                "source": f"{e.source_file}#record{e.source_record_index}"}


def _select_events(incident: Incident, alerts: list[Alert], stored: dict[str, NormalizedEvent]) -> list[NormalizedEvent]:
    chosen: list[str] = []
    for a in alerts:
        ids = [i for i in a.event_ids if i in stored]
        pick = ids if len(ids) <= PER_ALERT_EVENTS else ids[: PER_ALERT_EVENTS // 2] + ids[-PER_ALERT_EVENTS // 2:]
        chosen.extend(pick)
    alert_ev = {i for a in alerts for i in a.event_ids}
    chosen.extend(i for i in incident.event_ids if i in stored and i not in alert_ev)  # follow-on / ML windows
    seen, out = set(), []
    for i in chosen:
        if i not in seen:
            seen.add(i)
            out.append(stored[i])
        if len(out) >= MAX_EVENTS_IN_PROMPT:
            break
    out.sort(key=lambda e: (e.timestamp, e.event_id))
    return out


def build_context(repo: Repository, incident: Incident, index: KnowledgeIndex | None, mapper: MitreMapper,
                  top_k: int = 3, ml_available: bool = True) -> InvestigationContext:
    alerts = repo.get_alerts(incident.alert_ids)
    assessments = repo.get_assessments(incident.assessment_ids)
    stored_list = repo.get_events_by_ids(incident.event_ids)
    stored = {e.event_id: e for e in stored_list}
    events = _select_events(incident, alerts, stored)
    injected = [e.event_id for e in stored_list
                if detect_injection(" ".join(str(x) for x in (e.message, e.user, e.host) if x))]

    knowledge: list[dict] = []
    excluded: list[dict] = []
    citation_lookup: dict[str, list[str]] = {}
    candidates = mapper.map(alerts)
    if index is not None:
        queries: list[tuple[str, list[str] | None, int]] = []
        for rule_id in incident.rule_ids:
            a = next(x for x in alerts if x.rule_id == rule_id)
            queries.append((f"{a.rule_name}. {a.explanation[:300]}", None, top_k))
        if not incident.rule_ids:
            queries.append(("unusual authentication behaviour for a user account anomaly investigation", None, top_k))
        queries.append(("incident response analysis of suspicious authentication activity and evidence handling",
                        ["nist", "playbook", "curated"], 2))
        queries.append((incident.title, ["historical_example"], 2))
        seen: set[str] = set()
        for q, types, k in queries:
            for r in index.search(q, k=k, source_types=types):
                if r["chunk_id"] in seen:
                    continue
                seen.add(r["chunk_id"])
                rec = {**r, "query": q}
                (excluded if r.get("injection_suspected") else knowledge).append(rec)
        knowledge = knowledge[:MAX_KNOWLEDGE]
        for m in candidates:  # the ATT&CK page of each candidate technique
            cid = f"attack-{m.technique_id}::description::0"
            c = index.get_chunk(cid)
            if c and cid not in seen:
                seen.add(cid)
                rec = {**c, "score": None, "citation_id": cid, "query": f"ATT&CK page for {m.technique_id}"}
                (excluded if c.get("injection_suspected") else knowledge).append(rec)
            if c and not c.get("injection_suspected"):
                citation_lookup[m.technique_id] = [cid]
        candidates = mapper.map(alerts, citation_lookup)
    return InvestigationContext(
        incident=incident, alerts=alerts, assessments=assessments, events=events,
        valid_event_ids=set(stored), knowledge=knowledge, excluded_knowledge=excluded,
        mitre_candidates=candidates, knowledge_available=index is not None, ml_available=ml_available,
        log_injection_event_ids=injected, stored_events=stored_list,
    )

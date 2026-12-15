"""Evidence-driven MITRE ATT&CK mapping.

Candidate techniques come from config/mitre_mapping.yaml and are emitted only for
rules that fired in the incident. Technique IDs and names are verified against the
ATT&CK catalog extracted from the official STIX bundle (knowledge_base/attack_catalog.json).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from app.schemas.detection import Alert
from app.schemas.investigation import MitreMapping

CONF_ORDER = {"low": 0, "medium": 1, "high": 2}


class AttackCatalog:
    def __init__(self, techniques: dict[str, dict]):
        self.techniques = techniques

    @classmethod
    def load(cls, path: str | Path) -> "AttackCatalog":
        p = Path(path)
        if not p.exists():
            return cls({})
        return cls(json.loads(p.read_text(encoding="utf-8"))["techniques"])

    def __contains__(self, tid: str) -> bool:
        return tid in self.techniques

    def name(self, tid: str) -> str | None:
        t = self.techniques.get(tid)
        return t["full_name"] if t else None

    def url(self, tid: str) -> str | None:
        t = self.techniques.get(tid)
        return t["url"] if t else None


def _matches(cond: dict | None, observed: dict[str, Any]) -> bool:
    if not cond:
        return True
    for k, v in cond.items():
        if k.endswith("_gt"):
            if not observed.get(k[:-3], 0) > v:
                return False
        elif k.endswith("_eq"):
            if observed.get(k[:-3], 0) != v:
                return False
        elif observed.get(k) != v:
            return False
    return True


class MitreMapper:
    def __init__(self, config: dict, catalog: AttackCatalog):
        self.rules = config.get("rules", {})
        self.catalog = catalog

    def map(self, alerts: list[Alert], citation_lookup: dict[str, list[str]] | None = None) -> list[MitreMapping]:
        """Aggregate candidate techniques across alerts. `citation_lookup` maps technique ID ->
        retrieved citation IDs for that technique's ATT&CK page."""
        acc: dict[str, dict[str, Any]] = {}
        for a in alerts:
            observed = {**a.observed, "event_type": a.observed.get("event_type")}
            for cand in self.rules.get(a.rule_id, []):
                if not _matches(cand.get("when"), observed):
                    continue
                tid = cand["technique"]
                if tid not in self.catalog:
                    continue  # never emit a technique that is not in the verified catalog
                m = acc.setdefault(tid, {"events": [], "alerts": [], "reasons": [], "conf": "low"})
                m["events"].extend(a.event_ids)
                m["alerts"].append(a.alert_id)
                m["reasons"].append(f"{a.rule_id}: {cand['reason']}")
                if CONF_ORDER[cand["confidence"]] > CONF_ORDER[m["conf"]]:
                    m["conf"] = cand["confidence"]
        out = []
        for tid, m in sorted(acc.items()):
            reasons = list(dict.fromkeys(m["reasons"]))
            out.append(MitreMapping(
                technique_id=tid,
                technique_name=self.catalog.name(tid) or tid,
                evidence_event_ids=list(dict.fromkeys(m["events"]))[:50],
                alert_ids=list(dict.fromkeys(m["alerts"])),
                citation_ids=(citation_lookup or {}).get(tid, [])[:2],
                rationale=" ".join(reasons) + " This is a hypothesis: log evidence alone cannot confirm the "
                                              "technique or the actor's intent.",
                confidence=m["conf"],
                is_hypothesis=True,
            ))
        return out

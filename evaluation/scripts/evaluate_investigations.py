"""End-to-end investigation success on labelled synthetic attacks (offline analyst, deployed model and index).

Unit: one injected attack. Ten datasets (seeds 3001-3010) with 19 attacks each. Criteria were fixed before the first run:
  detected   - an incident contains at least one of the attack's malicious events
  evidence   - the best-matching incident contains at least 80% of them
  classified - that incident's investigation names the expected ATT&CK technique(s), listed in EXPECTED
  grounded   - the checker below finds no unsupported event, alert, citation, technique, IP address or account
  success    - all four
The checker reads SQLite directly and does not use the application's own validator. Dates are reported separately.

Limits: the project defines both the attacks and the rule-to-technique table, so "classified" is partly circular. The
offline analyst fills templates from evidence, so grounding says nothing about an LLM.

Usage: python -m evaluation.scripts.evaluate_investigations   (about 5 minutes)
"""

from __future__ import annotations

import json
import random
import re
import sqlite3
import tempfile
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path

from app.api.state import AppState
from app.core.config import PROJECT_ROOT, Settings
from app.investigation.mitre import AttackCatalog
from app.investigation.providers import OfflineAnalyst
from app.rag.embeddings import SentenceTransformerEmbedder
from app.rag.index import KnowledgeIndex
from app.reporting.report import build_report, to_html, to_markdown
from evaluation.scripts.experiment_false_positives import COLS
from scripts import generate_synthetic_data as gen

OUT = PROJECT_ROOT / "evaluation" / "results" / "investigation_evaluation.json"
SEEDS = list(range(3001, 3011))
MIN_EVIDENCE = 0.8
GUESSING = {"T1110", "T1110.001"}
EXPECTED: dict[str, list[set[str]]] = {  # one technique from every set must be named
    "brute_force": [GUESSING], "low_and_slow_bruteforce": [GUESSING], "password_spray": [{"T1110.003"}],
    "distributed_credential_attack": [{"T1110.004"}], "internal_port_scan": [{"T1046"}],
    "off_hours_new_ip_login": [{"T1078"}], "brute_force_success": [GUESSING, {"T1078"}],
    "compromise_chain": [{"T1098.007"}, {"T1070"}]}
IP_RX = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
USER_RX = re.compile(r"\b(?:user\d\d|svc_\w+|admin\d\d)\b")
DATE_RX = re.compile(r"20\d\d-\d\d-\d\d")
CRITERIA = ("detected", "evidence", "classified", "grounded", "success")


def check_grounding(inc, inv, events: dict, index, catalog) -> tuple[Counter, Counter]:
    """Return (references checked, references not supported) by kind."""
    checked, bad = Counter(), Counter()

    def check(kind: str, ok: bool) -> None:
        checked[kind] += 1
        bad[kind] += not ok

    o, rows = inv.output, [events[e] for e in inc.event_ids]
    ips = {r[k] for r in rows for k in ("src_ip", "dst_ip") if r[k]}
    users, days = {r["user"] for r in rows if r["user"]}, {r["timestamp"][:10] for r in rows}
    for group in ([i.event_ids for i in o.observed_evidence] + [h.supporting_event_ids for h in o.hypotheses]
                  + [m.evidence_event_ids for m in o.mitre_mappings]):
        for e in group:
            check("event", e in inc.event_ids and e in events)
    for r in o.rule_findings:
        check("alert", r.alert_id in inc.alert_ids)
    for m in o.mitre_mappings:
        check("technique", catalog.name(m.technique_id) == m.technique_name)
        for c in m.citation_ids:
            check("technique_page", c.startswith(f"attack-{m.technique_id}::"))
    for r in inv.retrieved_citations:
        if not r.get("excluded"):
            check("citation", (index.get_chunk(r["citation_id"]) or {}).get("text") == r["text"])
    text = " ".join([o.summary, o.uncertainty, o.ml_assessment.summary, *o.recommended_steps,
                     *(i.description for i in o.observed_evidence), *(h.statement for h in o.hypotheses),
                     *(m.rationale for m in o.mitre_mappings), *(r.interpretation for r in o.rule_findings)])
    for kind, rx, known in (("ip_in_text", IP_RX, ips), ("account_in_text", USER_RX, users),
                            ("date_in_text", DATE_RX, days)):
        for x in rx.findall(text):
            check(kind, x in known)
    return checked, bad


def attack_events(attack: dict, events: dict) -> set[str]:
    ent = attack["entities"]
    users = set(ent.get("users", [])) | ({ent["user"]} if "user" in ent else set())
    start, end = attack["start"][:19], attack["end"][:19]
    return {k for k, e in events.items()
            if e["scenario"] == attack["scenario"] and start <= e["timestamp"][:19] <= end
            and (not users or e["user"] in users)}


def run_seed(seed: int, root: Path, index, catalog) -> dict:
    g = gen.Gen(random.Random(seed))
    users = gen.make_users(g.rng)
    gen.benign_activity(g, users)
    gen.inject_attacks(g, users)
    g.auth.sort(key=lambda r: (r["timestamp"], r["user"], r["outcome"]))
    g.other.sort(key=lambda r: r["timestamp"])
    gen.write_csv(root / "auth.csv", g.auth, COLS)
    st = AppState(Settings(data_dir=root / "runtime", llm_provider="offline"), index=index, provider=OfflineAnalyst())
    st.ingestion.ingest_bytes("auth.csv", (root / "auth.csv").read_bytes())
    st.ingestion.ingest_bytes("other.jsonl", "\n".join(json.dumps(r) for r in g.other).encode())
    st.pipeline.run()
    events = {}
    with closing(sqlite3.connect(st.settings.database_path)) as conn:
        conn.row_factory = sqlite3.Row
        for r in conn.execute("SELECT event_id, timestamp, user, src_ip, dst_ip, label, raw_json FROM events"):
            events[r["event_id"]] = {**dict(r), "scenario": json.loads(r["raw_json"]).get("scenario")}

    incidents, checked, bad, reports = st.repo.list_incidents(), Counter(), Counter(), 0
    techniques, ungrounded = {}, set()
    for inc in incidents:
        inv = st.investigations.investigate(inc.incident_id)
        c, b = check_grounding(inc, inv, events, index, catalog)
        checked += c
        bad += b
        if not inv.validation.valid or any(n for k, n in b.items() if k != "date_in_text"):
            ungrounded.add(inc.incident_id)
        techniques[inc.incident_id] = {m.technique_id for m in inv.output.mitre_mappings}
        report = build_report(st.repo, inc, inv)
        reports += bool(to_markdown(report) and to_html(report))

    attacks = []
    for a in g.scenarios:
        ev = attack_events(a, events)
        best = max(incidents, key=lambda i: len(ev & set(i.event_ids)))
        share = len(ev & set(best.event_ids)) / len(ev)
        found = share > 0
        row = {"attack": a["scenario"], "evidence_share": share, "detected": found, "evidence": share >= MIN_EVIDENCE,
               "classified": found and all(t & techniques[best.incident_id] for t in EXPECTED[a["scenario"]]),
               "grounded": found and best.incident_id not in ungrounded}
        attacks.append({**row, "success": all(row[k] for k in CRITERIA[:4])})
    summary = []
    for i in incidents:
        kinds = {events[e]["scenario"] for e in i.event_ids}
        summary.append({
            "severity": i.severity, "malicious": any(events[e]["label"] == "malicious" for e in i.event_ids),
            "cause": next((k for k in ("benign_forgotten_password", "benign_admin_change") if k in kinds), "other")})
    return {"events": len(events), "attacks": attacks, "incidents": summary, "checked": checked, "bad": bad,
            "reports": reports}


def totals(rows: list[dict]) -> dict:
    return {"attacks": len(rows), **{k: sum(r[k] for r in rows) for k in CRITERIA},
            "mean_evidence_share": round(sum(r["evidence_share"] for r in rows) / len(rows), 3)}


def main() -> None:
    index = KnowledgeIndex.load(PROJECT_ROOT / "data" / "index")
    index.embedder = SentenceTransformerEmbedder(index.manifest["embedder"].split(":", 1)[1])
    catalog = AttackCatalog.load(PROJECT_ROOT / "knowledge_base" / "attack_catalog.json")
    runs = []
    for seed in SEEDS:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            runs.append(run_seed(seed, Path(td), index, catalog))
    attacks = [a for r in runs for a in r["attacks"]]
    incidents = [i for r in runs for i in r["incidents"]]
    checked, bad = Counter(), Counter()
    for r in runs:
        checked.update(r["checked"])
        bad.update(r["bad"])
    by_attack = defaultdict(list)
    for a in attacks:
        by_attack[a["attack"]].append(a)
    by_severity = {s: [i["malicious"] for i in incidents if i["severity"] == s]
                   for s in ("critical", "high", "medium", "low")}
    result = {
        "synthetic": True, "analyst": "offline templates, not an LLM", "seeds": SEEDS,
        "events": sum(r["events"] for r in runs),
        "criteria": {"minimum_evidence_share": MIN_EVIDENCE,
                     "expected_techniques": {k: [sorted(s) for s in v] for k, v in EXPECTED.items()}},
        "overall": totals(attacks), "by_attack": {k: totals(v) for k, v in by_attack.items()},
        "incidents": {
            "total": len(incidents), "with_malicious_events": sum(i["malicious"] for i in incidents),
            "by_severity": {s: {"total": len(v), "with_malicious_events": sum(v)} for s, v in by_severity.items()},
            "false_positive_causes": dict(Counter(f"{i['severity']}: {i['cause']}" for i in incidents
                                                  if not i["malicious"]).most_common())},
        "references_checked": dict(checked), "references_unsupported": dict(bad),
        "reports_rendered": sum(r["reports"] for r in runs),
    }
    OUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

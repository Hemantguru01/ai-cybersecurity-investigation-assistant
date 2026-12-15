"""Correlation evaluation.

1. Curated cases (evaluation/datasets/correlation_cases.json): exact expected groupings.
2. Synthetic scenario check: run the full pipeline (rules + correlation, no ML) on the
   labelled synthetic dataset and measure, per injected scenario, whether all of its
   alerts land in ONE incident (fragmentation) and whether incidents mix alerts of
   different scenarios (over-merging).

Usage: python -m evaluation.scripts.evaluate_correlation
"""

from __future__ import annotations

import json
import tempfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.core.config import PROJECT_ROOT, get_settings, load_yaml_config
from app.correlation.engine import CorrelationEngine
from app.schemas.detection import Alert

T0 = datetime(2026, 10, 1, 10, 0, tzinfo=timezone.utc)
OUT = PROJECT_ROOT / "evaluation" / "results"


def _alert(spec: dict) -> Alert:
    ents = {k: spec[k] for k in ("user", "src_ip", "users", "host") if k in spec}
    if "ips" in spec:
        ents["src_ips"] = spec["ips"]
    start = T0 + timedelta(minutes=spec["minute"])
    return Alert(alert_id=spec["id"], rule_id=spec["rule"], rule_name=spec["rule"], severity="medium",
                 title=spec["id"], rationale="", explanation="", event_ids=[f"evt_{spec['id']}"], first_seen=start,
                 last_seen=start + timedelta(minutes=spec.get("duration", 5)), entities=ents,
                 observed=spec.get("observed", {}), rule_config={}, created_at=T0)


def run_case(engine: CorrelationEngine, case: dict) -> dict:
    incidents = engine.correlate([_alert(a) for a in case["alerts"]], [])
    got = sorted(sorted(i.alert_ids) for i in incidents)
    exp = sorted(sorted(g) for g in case["expected"])
    return {"name": case["name"], "expected": exp, "got": got, "correct": got == exp}


def scenario_check(settings) -> dict:
    from app.core.pipeline import Pipeline
    from app.database.repository import Repository
    from app.ingestion.service import IngestionService

    with tempfile.TemporaryDirectory() as td:
        s = settings.model_copy(update={"data_dir": Path(td), "db_path": None, "models_dir": Path(td) / "nomodel"})
        repo = Repository(s.database_path)
        ing = IngestionService(repo, s)
        for f in ("synthetic_auth_full.csv", "synthetic_network_system.jsonl"):
            ing.ingest_bytes(f, (PROJECT_ROOT / "data" / "synthetic" / f).read_bytes())
        Pipeline(repo, s).run()
        with repo.connect() as conn:
            scen = {r[0]: json.loads(r[1]).get("scenario", "unknown")
                    for r in conn.execute("SELECT event_id, raw_json FROM events")}
        alerts = {a.alert_id: a for a in repo.list_alerts()}
        incidents = repo.list_incidents()
    manifest = json.loads((PROJECT_ROOT / "data" / "synthetic" / "scenario_manifest.json").read_text())

    def alert_scenario(a: Alert) -> str:
        names = [scen.get(e, "unknown") for e in a.event_ids]
        mal = [n for n in names if n not in ("normal", "benign_forgotten_password", "benign_admin_change")]
        return max(set(mal), key=mal.count) if mal else "benign"

    # scenario instances are identified by (scenario name, first entity)
    inst_alerts: dict[str, set[str]] = defaultdict(set)
    for a in alerts.values():
        sc = alert_scenario(a)
        if sc == "benign":
            continue
        key = f"{sc}|{a.first_seen:%Y-%m-%d}"
        inst_alerts[key].add(a.alert_id)
    inc_of = {aid: i.incident_id for i in incidents for aid in i.alert_ids}
    fragmented = {k: len({inc_of[a] for a in v}) for k, v in inst_alerts.items()}
    mixed = 0
    mixed_sets = []
    benign_with_malicious = 0
    for i in incidents:
        kinds = {alert_scenario(alerts[a]) for a in i.alert_ids}
        mal = kinds - {"benign"}
        if len(mal) > 1:
            mixed += 1
            mixed_sets.append(sorted(mal))
        if mal and "benign" in kinds:
            benign_with_malicious += 1
    return {
        "scenarios_in_manifest": len(manifest["scenarios"]),
        "scenario_instances_with_alerts": len(inst_alerts),
        "instances_in_single_incident": sum(1 for v in fragmented.values() if v == 1),
        "fragmented_instances": {k: v for k, v in fragmented.items() if v > 1},
        "incidents_total": len(incidents),
        "incidents_mixing_different_malicious_scenarios": mixed,
        "mixed_scenario_label_sets": mixed_sets,
        "mixed_note": "The generator labels the first stage of 'compromise_chain' as 'brute_force_success' "
                      "(it reuses the brute_force helper), so that pair is one injected attack chain.",
        "incidents_mixing_benign_and_malicious_alerts": benign_with_malicious,
        "note": "Scenario instance = (scenario name, date of first alert). ML scoring disabled for this check.",
    }


def main() -> None:
    settings = get_settings()
    engine = CorrelationEngine(load_yaml_config("correlation.yaml"))
    cases = json.loads((PROJECT_ROOT / "evaluation" / "datasets" / "correlation_cases.json").read_text())["cases"]
    results = [run_case(engine, c) for c in cases]
    out = {"curated_cases": {"total": len(results), "correct": sum(r["correct"] for r in results),
                             "results": results},
           "synthetic_scenarios": scenario_check(settings)}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "correlation_evaluation.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps({"curated": f"{out['curated_cases']['correct']}/{out['curated_cases']['total']}",
                      **out["synthetic_scenarios"]}, indent=2))


if __name__ == "__main__":
    main()

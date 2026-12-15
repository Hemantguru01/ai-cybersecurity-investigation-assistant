"""Processing pipeline: detection -> ML scoring -> correlation over all stored events.

Detection and scoring are recomputed over the full event store on each run so
that baselines and sliding windows see all data; IDs are deterministic, so the
result is idempotent. Analyst review state of incidents is preserved.
"""

from __future__ import annotations

import time
from typing import Any

from app.core.config import Settings, load_yaml_config
from app.core.logging import get_logger
from app.core.utils import make_id, utcnow
from app.correlation.engine import CorrelationEngine
from app.database.repository import Repository
from app.detection.rules import RuleEngine
from app.ml.features import build_windows
from app.ml.model import AnomalyModel

log = get_logger(__name__)


class Pipeline:
    def __init__(self, repo: Repository, settings: Settings):
        self.repo = repo
        self.settings = settings
        self.rules = RuleEngine(load_yaml_config("detection_rules.yaml", settings.config_dir))
        self.correlator = CorrelationEngine(load_yaml_config("correlation.yaml", settings.config_dir))
        self._model: AnomalyModel | None = None

    @property
    def model_dir(self):
        return self.settings.models_dir / self.settings.ml_model_name

    def model(self) -> AnomalyModel | None:
        if self._model is None and AnomalyModel.exists(self.model_dir):
            self._model = AnomalyModel.load(self.model_dir)
        return self._model

    def run(self) -> dict[str, Any]:
        t0 = time.perf_counter()
        events = self.repo.all_events_frame()
        timings: dict[str, float] = {}

        t = time.perf_counter()
        alerts = self.rules.run(events)
        self.repo.replace_alerts(alerts)
        timings["detection_s"] = round(time.perf_counter() - t, 3)

        t = time.perf_counter()
        model = self.model()
        assessments = []
        ml_status = "model_not_trained"
        if model is not None:
            windows = build_windows(events)
            assessments = model.assess(windows, triage=self.correlator.cfg["anomaly"]) if not windows.empty else []
            ml_status = "scored"
        self.repo.replace_assessments(assessments)
        timings["ml_scoring_s"] = round(time.perf_counter() - t, 3)

        t = time.perf_counter()
        standalone = None
        if model is not None:
            q = str(self.correlator.cfg["anomaly"].get("standalone_score_quantile", "0.99"))
            standalone = model.metadata["train_score_quantiles"].get(q)
            standalone = max(standalone, model.threshold) if standalone is not None else model.threshold
        incidents = self.correlator.correlate(alerts, assessments, events=events, standalone_threshold=standalone)
        inc_stats = self.repo.upsert_incidents(incidents)
        timings["correlation_s"] = round(time.perf_counter() - t, 3)
        timings["total_s"] = round(time.perf_counter() - t0, 3)

        result = {
            "run_id": make_id("run", utcnow().isoformat()),
            "completed_at": utcnow().isoformat(),
            "events": int(len(events)),
            "alerts": len(alerts),
            "ml_status": ml_status,
            "ml_model_version": model.metadata["model_version"] if model else None,
            "assessments": len(assessments),
            "anomalous_windows": sum(a.is_anomalous for a in assessments),
            "low_priority_windows": sum(a.priority == "low" for a in assessments),
            "incidents": len(incidents),
            "incident_changes": inc_stats,
            "timings": timings,
        }
        self.repo.save_pipeline_run(result["run_id"], result)
        log.info("pipeline run: %s events, %s alerts, %s incidents in %.2fs",
                 result["events"], result["alerts"], result["incidents"], timings["total_s"])
        return result

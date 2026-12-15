"""FastAPI backend.

SECURITY BOUNDARY: this service is designed for LOCAL DEVELOPMENT / single-analyst use.
It binds to 127.0.0.1 by default. If CIA_API_KEY is set, every endpoint except
/health requires the header ``X-API-Key``. Requests for a host outside
CIA_ALLOWED_HOSTS, or sent by another website, are refused. There is no user management, TLS or
rate limiting, so do not expose it to untrusted networks as-is.
"""

from __future__ import annotations

import hmac
from typing import Annotated, Literal
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response

from app import __version__
from app.api.models import (EventPage, HealthResponse, IncidentDetail, IncidentSummary, IngestResponse,
                            KnowledgeSearchResponse, ReportCreated, StatusResponse)
from app.api.state import AppState
from app.core.config import Settings, get_settings
from app.core.logging import configure_logging
from app.core.utils import make_id, to_iso, utcnow
from app.ingestion.validation import UploadValidationError
from app.investigation.service import IncidentNotFound
from app.reporting.report import ReportError, build_report, to_html, to_markdown
from app.schemas.detection import (Alert, AnomalyAssessment, Incident, ReviewRecord, ReviewRequest, TimelineEntry)
from app.schemas.events import IngestionSummary, NormalizedEvent
from app.schemas.investigation import Investigation

BOUNDARY = ("local-development: bind 127.0.0.1; optional X-API-Key shared secret; no TLS, users or rate limiting. "
            "Not production-secure.")


def _hostname(netloc_or_origin: str) -> str | None:
    """Host name of a Host or Origin header value, or None if it has none or is malformed."""
    try:
        return urlsplit(netloc_or_origin if "://" in netloc_or_origin else f"//{netloc_or_origin}").hostname
    except ValueError:
        return None


def get_state(request: Request) -> AppState:
    return request.app.state.cia


# Module-level so FastAPI can resolve the annotation (postponed evaluation of annotations).
S = Annotated[AppState, Depends(get_state)]


def create_app(settings: Settings | None = None, state: AppState | None = None) -> FastAPI:
    configure_logging()
    settings = settings or get_settings()
    app = FastAPI(
        title="AI Cybersecurity Investigation Assistant API",
        version=__version__,
        description="Defensive investigation support: ingestion, explainable detection, ML anomaly scoring, "
                    "correlation, RAG knowledge search, evidence-validated investigations and reports. "
                    "Findings are signals for human review, never confirmed attacks. " + BOUNDARY,
    )
    app.state.cia = state or AppState(settings)

    def require_key(request: Request) -> None:
        key = request.app.state.cia.settings.api_key
        if key is None:
            return
        given = request.headers.get("X-API-Key", "")
        if not hmac.compare_digest(given.encode(), key.get_secret_value().encode()):
            raise HTTPException(status_code=401, detail="Missing or invalid X-API-Key")

    auth = [Depends(require_key)]

    allowed = {h.strip().lower() for h in settings.allowed_hosts.split(",") if h.strip()}

    @app.middleware("http")
    async def refuse_foreign_requests(request: Request, call_next):
        # Host check stops DNS rebinding; Origin check stops cross-site form posts.
        if _hostname(request.headers.get("host", "")) not in allowed:
            return JSONResponse({"detail": "Host not allowed. See CIA_ALLOWED_HOSTS."}, status_code=400)
        origin = request.headers.get("origin")
        if origin is not None and _hostname(origin) not in allowed:
            return JSONResponse({"detail": "Requests from other websites are not allowed"}, status_code=403)
        return await call_next(request)

    @app.exception_handler(UploadValidationError)
    async def _upload_err(_: Request, exc: UploadValidationError):
        return JSONResponse(status_code=exc.status_code, content={"detail": str(exc)})

    @app.exception_handler(RequestValidationError)
    async def _validation_err(_: Request, exc: RequestValidationError):
        # The rejected value is left out: echoing it back fails when it is not valid Unicode.
        return JSONResponse({"detail": [{k: e[k] for k in ("type", "loc", "msg")} for e in exc.errors()]}, status_code=422)

    # ----------------------------------------------------------------- health
    @app.get("/health", response_model=HealthResponse, tags=["system"])
    def health():
        return HealthResponse(status="ok", version=__version__)

    @app.get("/status", response_model=StatusResponse, tags=["system"], dependencies=auth)
    def status(st: S):
        model = st.pipeline.model()
        idx = st.index
        counts = {t: st.repo.count(t) for t in ("events", "alerts", "anomaly_assessments", "incidents",
                                                "investigations", "reports", "ingestion_batches")}
        return StatusResponse(
            counts=counts,
            ml_model={k: model.metadata.get(k) for k in ("model_name", "model_version", "threshold", "trained_at",
                                                         "training_dataset", "synthetic_training_data",
                                                         "limitations")} if model else None,
            knowledge_index={k: v for k, v in idx.manifest.items() if k != "sources"} if idx else None,
            knowledge_index_error=st.index_error,
            llm_provider=st.investigations.provider.name,
            llm_model=getattr(st.investigations.provider, "model", None),
            last_pipeline_run=st.repo.last_pipeline_run(),
            security_boundary=BOUNDARY,
        )

    # -------------------------------------------------------------- ingestion
    @app.post("/ingest", response_model=IngestResponse, tags=["ingestion"], dependencies=auth)
    async def ingest(st: S, request: Request, file: UploadFile = File(...),
                     process: bool = Query(True, description="Run detection, ML scoring and correlation afterwards")):
        limit = int(st.settings.max_upload_mb * 1024 * 1024)
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > limit + 1024 * 64:
            raise HTTPException(413, f"Upload exceeds limit of {st.settings.max_upload_mb} MB")
        data = bytearray()
        while chunk := await file.read(1024 * 1024):
            data.extend(chunk)
            if len(data) > limit:
                raise HTTPException(413, f"Upload exceeds limit of {st.settings.max_upload_mb} MB")
        summary, _ = st.ingestion.ingest_bytes(file.filename or "", bytes(data))
        pipeline = st.pipeline.run() if process else None
        return IngestResponse(summary=summary, pipeline=pipeline)

    @app.get("/ingestions", response_model=list[IngestionSummary], tags=["ingestion"], dependencies=auth)
    def ingestions(st: S):
        return st.repo.list_ingestions()

    @app.post("/pipeline/run", tags=["ingestion"], dependencies=auth)
    def run_pipeline(st: S):
        return st.pipeline.run()

    # ----------------------------------------------------------------- events
    @app.get("/events", response_model=EventPage, tags=["events"], dependencies=auth)
    def events(st: S, user: str | None = None, src_ip: str | None = None,
               category: Literal["authentication", "network", "system"] | None = None,
               outcome: Literal["success", "failure", "unknown"] | None = None, batch_id: str | None = None,
               limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0, le=1_000_000_000)):
        items, total = st.repo.list_events(user=user, src_ip=src_ip, category=category, outcome=outcome,
                                           batch_id=batch_id, limit=limit, offset=offset)
        return EventPage(total=total, limit=limit, offset=offset, items=items)

    @app.get("/events/{event_id}", response_model=NormalizedEvent, tags=["events"], dependencies=auth)
    def event(st: S, event_id: str):
        e = st.repo.get_event(event_id)
        if not e:
            raise HTTPException(404, "Event not found")
        return e

    # ----------------------------------------------------------------- alerts
    @app.get("/alerts", response_model=list[Alert], tags=["detection"], dependencies=auth)
    def alerts(st: S, severity: Literal["low", "medium", "high", "critical"] | None = None,
               rule_id: str | None = None):
        return st.repo.list_alerts(severity=severity, rule_id=rule_id)

    @app.get("/alerts/{alert_id}", response_model=Alert, tags=["detection"], dependencies=auth)
    def alert(st: S, alert_id: str):
        a = st.repo.get_alerts([alert_id])
        if not a:
            raise HTTPException(404, "Alert not found")
        return a[0]

    @app.get("/anomalies", response_model=list[AnomalyAssessment], tags=["detection"], dependencies=auth)
    def anomalies(st: S, anomalous_only: bool = True, limit: int = Query(200, ge=1, le=5000)):
        return st.repo.list_assessments(anomalous_only=anomalous_only, limit=limit)

    # -------------------------------------------------------------- incidents
    @app.get("/incidents", response_model=list[IncidentSummary], tags=["incidents"], dependencies=auth)
    def incidents(st: S, include_superseded: bool = False):
        return [IncidentSummary(
            incident_id=i.incident_id, title=i.title, severity=i.severity, status=i.status,
            review_state=i.review_state, first_seen=to_iso(i.first_seen), last_seen=to_iso(i.last_seen),
            rule_ids=i.rule_ids, alert_count=len(i.alert_ids), anomaly_count=len(i.assessment_ids),
            event_count=len(i.event_ids), entities=i.entities)
            for i in st.repo.list_incidents(include_superseded=include_superseded)]

    def _incident(st: AppState, incident_id: str) -> Incident:
        inc = st.repo.get_incident(incident_id)
        if not inc:
            raise HTTPException(404, "Incident not found")
        return inc

    @app.get("/incidents/{incident_id}", response_model=IncidentDetail, tags=["incidents"], dependencies=auth)
    def incident_detail(st: S, incident_id: str, timeline_limit: int = Query(500, ge=1, le=5000)):
        inc = _incident(st, incident_id)
        alerts_ = st.repo.get_alerts(inc.alert_ids)
        by_event: dict[str, list[str]] = {}
        for a in alerts_:
            for e in a.event_ids:
                by_event.setdefault(e, []).append(a.alert_id)
        evs = st.repo.get_events_by_ids(inc.event_ids)
        timeline = [TimelineEntry(timestamp=e.timestamp, event_id=e.event_id, event_category=e.event_category,
                                  event_type=e.event_type, outcome=e.outcome, user=e.user, src_ip=e.src_ip,
                                  dst_ip=e.dst_ip, host=e.host, alert_ids=by_event.get(e.event_id, []))
                    for e in evs[:timeline_limit]]
        invs = [{"investigation_id": v.investigation_id, "created_at": to_iso(v.created_at), "provider": v.provider,
                 "model": v.model, "is_llm_generated": v.is_llm_generated, "validation_valid": v.validation.valid,
                 "issues": len(v.validation.issues)} for v in st.repo.list_investigations(incident_id)]
        return IncidentDetail(incident=inc, alerts=alerts_, anomalies=st.repo.get_assessments(inc.assessment_ids),
                              timeline=timeline, timeline_total=len(evs), investigations=invs,
                              reviews=st.repo.list_reviews(incident_id), reports=st.repo.list_reports(incident_id))

    @app.post("/incidents/{incident_id}/review", response_model=ReviewRecord, tags=["incidents"], dependencies=auth)
    def review(st: S, incident_id: str, body: ReviewRequest):
        inc = _incident(st, incident_id)
        if body.status is None and body.review_state is None and not body.notes:
            raise HTTPException(422, "Provide a status, a review_state or notes")
        if body.status == "superseded":
            raise HTTPException(422, "'superseded' is set by correlation only")
        now = utcnow()
        rec = ReviewRecord(review_id=make_id("rev", incident_id, now.isoformat()), incident_id=incident_id,
                           created_at=now, **body.model_dump())
        st.repo.save_review(rec)
        if body.status:
            inc.status = body.status
        if body.review_state:
            inc.review_state = body.review_state
        inc.updated_at = now
        st.repo.update_incident(inc)
        return rec

    @app.get("/incidents/{incident_id}/reviews", response_model=list[ReviewRecord], tags=["incidents"],
             dependencies=auth)
    def reviews(st: S, incident_id: str):
        _incident(st, incident_id)
        return st.repo.list_reviews(incident_id)

    # --------------------------------------------------------- investigations
    @app.post("/incidents/{incident_id}/investigate", response_model=Investigation, tags=["investigation"],
              dependencies=auth)
    def investigate(st: S, incident_id: str):
        try:
            return st.investigations.investigate(incident_id)
        except IncidentNotFound:
            raise HTTPException(404, "Incident not found") from None

    @app.get("/incidents/{incident_id}/investigations", response_model=list[Investigation],
             tags=["investigation"], dependencies=auth)
    def investigations(st: S, incident_id: str):
        _incident(st, incident_id)
        return st.repo.list_investigations(incident_id)

    @app.get("/investigations", tags=["investigation"], dependencies=auth)
    def all_investigations(st: S):
        return [{"investigation_id": v.investigation_id, "incident_id": v.incident_id,
                 "created_at": to_iso(v.created_at), "provider": v.provider, "model": v.model,
                 "is_llm_generated": v.is_llm_generated, "validation_valid": v.validation.valid,
                 "issues": len(v.validation.issues), "fallback_reason": v.fallback_reason}
                for v in st.repo.list_investigations()]

    @app.get("/investigations/{investigation_id}", response_model=Investigation, tags=["investigation"],
             dependencies=auth)
    def investigation(st: S, investigation_id: str):
        v = st.repo.get_investigation(investigation_id)
        if not v:
            raise HTTPException(404, "Investigation not found")
        return v

    # -------------------------------------------------------------- knowledge
    @app.get("/knowledge/search", response_model=KnowledgeSearchResponse, tags=["knowledge"], dependencies=auth)
    def knowledge_search(st: S, q: str = Query(..., min_length=2, max_length=500),
                         k: int = Query(5, ge=1, le=20),
                         source_type: list[Literal["mitre_attack", "nist", "playbook", "curated",
                                                   "historical_example"]] | None = Query(None)):
        idx = st.index
        if idx is None:
            raise HTTPException(503, st.index_error or "Knowledge index unavailable")
        res = idx.search(q, k=k, source_types=source_type)
        return KnowledgeSearchResponse(query=q, k=k, embedder=idx.manifest["embedder"], results=[{
            "citation_id": r["chunk_id"], "score": r["score"], "title": r["title"], "publisher": r["publisher"],
            "url": r["url"], "section": r.get("section"), "page": r.get("page"), "source_type": r["source_type"],
            "text": r["text"], "injection_suspected": bool(r.get("injection_suspected"))} for r in res])

    # ---------------------------------------------------------------- reports
    @app.post("/incidents/{incident_id}/report", response_model=ReportCreated, tags=["reports"], dependencies=auth)
    def create_report(st: S, incident_id: str, investigation_id: str | None = None):
        inc = _incident(st, incident_id)
        if investigation_id:
            inv = st.repo.get_investigation(investigation_id)
            if not inv:
                raise HTTPException(404, "Investigation not found")
        else:
            invs = st.repo.list_investigations(incident_id)
            if not invs:
                raise HTTPException(409, "Run an investigation for this incident before generating a report")
            inv = invs[0]
        try:
            rep = build_report(st.repo, inc, inv)
        except ReportError as exc:
            raise HTTPException(422, str(exc)) from exc
        st.repo.save_report(rep)
        rid = rep["report_id"]
        return ReportCreated(report_id=rid, incident_id=incident_id, investigation_id=inv.investigation_id,
                             generated_at=rep["generated_at"],
                             downloads={f: f"/reports/{rid}?format={f}" for f in ("json", "markdown", "html")})

    @app.get("/reports", tags=["reports"], dependencies=auth)
    def reports(st: S, incident_id: str | None = None):
        return st.repo.list_reports(incident_id)

    @app.get("/reports/{report_id}", tags=["reports"], dependencies=auth)
    def get_report(st: S, report_id: str, format: Literal["json", "markdown", "html"] = "json",
                   download: bool = False):
        rep = st.repo.get_report(report_id)
        if not rep:
            raise HTTPException(404, "Report not found")
        ext = {"json": "json", "markdown": "md", "html": "html"}[format]
        disp = {"Content-Disposition": f'attachment; filename="{report_id}.{ext}"'} if download else {}
        if format == "markdown":
            return Response(to_markdown(rep), media_type="text/markdown; charset=utf-8", headers=disp)
        if format == "html":
            return Response(to_html(rep), media_type="text/html; charset=utf-8",
                            headers={**disp, "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})
        return JSONResponse(rep, headers=disp)

    return app

# Run with: uvicorn app.api.main:create_app --factory --host 127.0.0.1 --port 8000

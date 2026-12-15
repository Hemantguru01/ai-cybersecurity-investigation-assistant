"""API request/response models (in addition to the domain schemas)."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from app.schemas.detection import Alert, AnomalyAssessment, Incident, ReviewRecord, TimelineEntry
from app.schemas.events import IngestionSummary, NormalizedEvent
from app.schemas.investigation import Investigation


class HealthResponse(BaseModel):
    status: str
    version: str


class StatusResponse(BaseModel):
    counts: dict[str, int]
    ml_model: dict[str, Any] | None
    knowledge_index: dict[str, Any] | None
    knowledge_index_error: str | None
    llm_provider: str
    llm_model: str | None
    last_pipeline_run: dict[str, Any] | None
    security_boundary: str


class IngestResponse(BaseModel):
    summary: IngestionSummary
    pipeline: dict[str, Any] | None


class EventPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[NormalizedEvent]


class IncidentSummary(BaseModel):
    incident_id: str
    title: str
    severity: str
    status: str
    review_state: str
    first_seen: str
    last_seen: str
    rule_ids: list[str]
    alert_count: int
    anomaly_count: int
    event_count: int
    entities: dict[str, list[str]]


class IncidentDetail(BaseModel):
    incident: Incident
    alerts: list[Alert]
    anomalies: list[AnomalyAssessment]
    timeline: list[TimelineEntry]
    timeline_total: int
    investigations: list[dict[str, Any]]
    reviews: list[ReviewRecord]
    reports: list[dict[str, Any]]


class KnowledgeResult(BaseModel):
    citation_id: str
    score: float
    title: str
    publisher: str
    url: str
    section: str | None
    page: int | None
    source_type: str
    text: str
    injection_suspected: bool


class KnowledgeSearchResponse(BaseModel):
    query: str
    k: int
    embedder: str
    results: list[KnowledgeResult]


class ReportCreated(BaseModel):
    report_id: str
    incident_id: str
    investigation_id: str
    generated_at: str
    downloads: dict[str, str]


class InvestigationResponse(Investigation):
    pass

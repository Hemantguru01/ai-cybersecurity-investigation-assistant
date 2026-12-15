"""Alert, anomaly assessment and incident schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["low", "medium", "high", "critical"]
SEVERITY_ORDER: dict[str, int] = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SEVERITIES: list[str] = ["low", "medium", "high", "critical"]


class Alert(BaseModel):
    alert_id: str
    rule_id: str
    rule_name: str
    severity: Severity
    title: str
    rationale: str = Field(description="Why this rule matters (static, from rule config)")
    explanation: str = Field(description="Why it fired for this evidence (dynamic)")
    event_ids: list[str]
    first_seen: datetime
    last_seen: datetime
    entities: dict[str, Any] = Field(default_factory=dict)
    observed: dict[str, Any] = Field(default_factory=dict, description="Observed values that crossed thresholds")
    rule_config: dict[str, Any] = Field(default_factory=dict, description="Thresholds used")
    created_at: datetime


class AnomalyAssessment(BaseModel):
    assessment_id: str
    model_name: str
    model_version: str
    entity_type: Literal["user"] = "user"
    entity: str
    window_start: datetime
    window_end: datetime
    anomaly_score: float = Field(description="Higher = more unusual relative to training data. NOT a probability.")
    threshold: float
    is_anomalous: bool
    priority: Literal["normal", "low"] = Field(
        default="normal", description="Review priority of an anomalous window. Low never hides the window or its score.")
    priority_reason: str | None = None
    features: dict[str, float]
    top_features: list[dict[str, Any]] = Field(
        default_factory=list, description="Heuristic per-feature deviation from training distribution"
    )
    event_ids: list[str]
    limitations: str
    created_at: datetime


IncidentStatus = Literal["open", "investigating", "closed", "superseded"]
ReviewState = Literal[
    "pending_review",
    "reviewed_true_positive",
    "reviewed_false_positive",
    "reviewed_benign",
    "needs_more_information",
]


class TimelineEntry(BaseModel):
    timestamp: datetime
    event_id: str
    event_category: str
    event_type: str
    outcome: str
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    host: str | None = None
    alert_ids: list[str] = Field(default_factory=list)


class Incident(BaseModel):
    incident_id: str
    title: str
    severity: Severity
    severity_rationale: list[str]
    correlation_rationale: list[str]
    alert_ids: list[str]
    assessment_ids: list[str]
    event_ids: list[str]
    entities: dict[str, list[str]]
    first_seen: datetime
    last_seen: datetime
    rule_ids: list[str]
    status: IncidentStatus = "open"
    review_state: ReviewState = "pending_review"
    created_at: datetime
    updated_at: datetime


class ReviewRequest(BaseModel):
    status: IncidentStatus | None = None
    review_state: ReviewState | None = None
    analyst: str = Field(min_length=1, max_length=100)
    notes: str = Field(default="", max_length=5000)


class ReviewRecord(ReviewRequest):
    review_id: str
    incident_id: str
    created_at: datetime

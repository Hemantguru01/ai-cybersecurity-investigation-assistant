"""Structured investigation output (LLM or offline analyst) and validation records."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

Confidence = Literal["low", "medium", "high"]


class EvidenceItem(BaseModel):
    description: str = Field(max_length=2000)
    event_ids: list[str] = Field(default_factory=list)


class Hypothesis(BaseModel):
    statement: str = Field(max_length=2000)
    supporting_event_ids: list[str] = Field(default_factory=list)
    confidence: Confidence = "low"
    label: Literal["hypothesis"] = "hypothesis"


class RuleFinding(BaseModel):
    alert_id: str
    interpretation: str = Field(max_length=2000)


class MLAssessmentSummary(BaseModel):
    summary: str = Field(max_length=3000)
    assessment_ids: list[str] = Field(default_factory=list)
    limitations: str = Field(max_length=3000)


class KnowledgeReference(BaseModel):
    citation_id: str
    relevance: str = Field(max_length=1500)


class MitreMapping(BaseModel):
    technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    technique_name: str
    evidence_event_ids: list[str] = Field(default_factory=list)
    alert_ids: list[str] = Field(default_factory=list)
    citation_ids: list[str] = Field(default_factory=list)
    rationale: str = Field(max_length=2000)
    confidence: Confidence = "low"
    is_hypothesis: bool = True


class InvestigationOutput(BaseModel):
    """Schema the LLM must return (as JSON). Also produced by the offline analyst."""

    summary: str = Field(max_length=4000)
    observed_evidence: list[EvidenceItem]
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    rule_findings: list[RuleFinding] = Field(default_factory=list)
    ml_assessment: MLAssessmentSummary
    knowledge: list[KnowledgeReference] = Field(default_factory=list)
    mitre_mappings: list[MitreMapping] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    uncertainty: str = Field(max_length=3000)
    recommended_steps: list[str] = Field(default_factory=list)
    human_review_required: bool = True


class ValidationIssue(BaseModel):
    kind: str
    detail: str
    location: str


class ValidationReport(BaseModel):
    valid: bool
    issues: list[ValidationIssue] = Field(default_factory=list)
    removed_references: int = 0
    checked_event_ids: int = 0
    checked_citations: int = 0
    checked_techniques: int = 0


class Investigation(BaseModel):
    investigation_id: str
    incident_id: str
    provider: str
    model: str | None = None
    prompt_version: str
    is_llm_generated: bool
    fallback_reason: str | None = None
    output: InvestigationOutput
    validation: ValidationReport
    retrieved_citations: list[dict[str, Any]]
    created_at: datetime
    duration_ms: int

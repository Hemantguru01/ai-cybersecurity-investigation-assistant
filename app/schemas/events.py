"""Normalized security event schema (see docs/SCHEMA.md)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

EventCategory = Literal["authentication", "network", "system"]
Outcome = Literal["success", "failure", "unknown"]


class NormalizedEvent(BaseModel):
    event_id: str = Field(description="Stable ID derived from normalized content (evt_...)")
    timestamp: datetime = Field(description="Event time, normalized to UTC")
    event_category: EventCategory
    event_type: str = Field(description="e.g. login, logout, connection, audit_log_cleared")
    outcome: Outcome = "unknown"
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    host: str | None = None
    protocol: str | None = None
    auth_method: str | None = None
    message: str | None = None
    # Provenance
    batch_id: str
    source_file: str
    source_record_index: int = Field(description="0-based index of the record in the source file")
    raw: dict[str, Any] = Field(description="Original record exactly as parsed (values as strings)")
    quality_flags: list[str] = Field(default_factory=list)
    # Ground-truth label carried by evaluation datasets only. Never used by detection.
    label: str | None = None


class RejectedRecord(BaseModel):
    record_index: int
    reason: str


class IngestionSummary(BaseModel):
    batch_id: str
    source_file: str
    file_sha256: str
    file_format: Literal["csv", "json", "jsonl"]
    log_type_detected: str
    total_records: int
    accepted: int
    rejected: int
    duplicates_in_file: int
    duplicates_existing: int
    category_counts: dict[str, int]
    quality_flag_counts: dict[str, int]
    time_range_start: datetime | None = None
    time_range_end: datetime | None = None
    errors: list[RejectedRecord] = Field(default_factory=list)
    errors_truncated: bool = False
    ingested_at: datetime

"""Ingestion orchestration: validate -> parse -> normalize -> deduplicate -> store."""

from __future__ import annotations

from collections import Counter
from typing import Any

from app.core.config import Settings, load_yaml_config
from app.core.utils import make_id, sha256_bytes, utcnow
from app.database.repository import Repository
from app.ingestion import parsers
from app.ingestion.normalizer import Normalizer, RecordRejected
from app.ingestion.validation import check_size, decode_text, detect_format, sanitize_filename
from app.schemas.events import IngestionSummary, NormalizedEvent, RejectedRecord

MAX_REPORTED_ERRORS = 200


def _json_safe(record: dict[str, Any]) -> dict[str, Any]:
    out = {}
    for k, v in record.items():
        if isinstance(v, (str, int, float, bool)) or v is None:
            out[str(k)] = v
        else:
            out[str(k)] = v if isinstance(v, (dict, list)) else str(v)
    return out


class IngestionService:
    def __init__(self, repo: Repository, settings: Settings):
        self.repo = repo
        self.settings = settings
        self.normalizer = Normalizer(
            load_yaml_config("field_mappings.yaml", settings.config_dir), settings.assume_timezone
        )

    def ingest_bytes(self, filename: str, data: bytes) -> tuple[IngestionSummary, list[NormalizedEvent]]:
        safe_name = sanitize_filename(filename)
        fmt = detect_format(safe_name)
        check_size(len(data), self.settings.max_upload_mb)
        text = decode_text(data)
        file_hash = sha256_bytes(data)
        ingested_at = utcnow()
        batch_id = make_id("batch", file_hash, safe_name, ingested_at.isoformat(), length=12)

        records, parse_errors = parsers.parse(text, fmt, self.settings.max_records_per_file)
        errors: list[RejectedRecord] = [RejectedRecord(record_index=i, reason=r) for i, r in parse_errors]
        failed_idx = {i for i, _ in parse_errors}

        accepted: list[NormalizedEvent] = []
        seen: set[str] = set()
        dup_in_file = 0
        for idx, rec in enumerate(records):
            if idx in failed_idx:
                continue
            flat = parsers.flatten(rec) if fmt != "csv" else rec
            try:
                ev = self.normalizer.normalize(
                    flat, batch_id=batch_id, source_file=safe_name, index=idx, raw=_json_safe(rec)
                )
            except RecordRejected as rj:
                errors.append(RejectedRecord(record_index=idx, reason=rj.reason))
                continue
            if ev.event_id in seen:
                dup_in_file += 1
                continue
            seen.add(ev.event_id)
            accepted.append(ev)

        existing = self.repo.existing_event_ids([e.event_id for e in accepted])
        new_events = [e for e in accepted if e.event_id not in existing]
        self.repo.insert_events(new_events)

        cats = Counter(e.event_category for e in new_events)
        flags = Counter(f for e in new_events for f in e.quality_flags)
        types = sorted(cats)
        errors.sort(key=lambda e: e.record_index)
        summary = IngestionSummary(
            batch_id=batch_id,
            source_file=safe_name,
            file_sha256=file_hash,
            file_format=fmt,
            log_type_detected="+".join(types) if types else "none",
            total_records=len(records),
            accepted=len(new_events),
            rejected=len(errors),
            duplicates_in_file=dup_in_file,
            duplicates_existing=len(existing),
            category_counts=dict(cats),
            quality_flag_counts=dict(flags),
            time_range_start=min((e.timestamp for e in new_events), default=None),
            time_range_end=max((e.timestamp for e in new_events), default=None),
            errors=errors[:MAX_REPORTED_ERRORS],
            errors_truncated=len(errors) > MAX_REPORTED_ERRORS,
            ingested_at=ingested_at,
        )
        self.repo.save_ingestion(summary)
        return summary, new_events

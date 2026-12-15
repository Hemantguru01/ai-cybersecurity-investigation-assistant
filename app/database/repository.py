"""SQLite persistence layer.

A short-lived connection is opened per operation, which keeps the repository
safe to use from FastAPI's worker threads. Nested structures are stored as JSON.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from app.core.utils import dumps, parse_iso, to_iso, utcnow
from app.schemas.detection import Alert, AnomalyAssessment, Incident, ReviewRecord
from app.schemas.events import IngestionSummary, NormalizedEvent
from app.schemas.investigation import Investigation

SCHEMA = """
CREATE TABLE IF NOT EXISTS ingestion_batches (
    batch_id TEXT PRIMARY KEY,
    source_file TEXT NOT NULL,
    file_sha256 TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    ingested_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    event_category TEXT NOT NULL,
    event_type TEXT NOT NULL,
    outcome TEXT NOT NULL,
    user TEXT,
    src_ip TEXT,
    dst_ip TEXT,
    src_port INTEGER,
    dst_port INTEGER,
    host TEXT,
    protocol TEXT,
    auth_method TEXT,
    message TEXT,
    batch_id TEXT NOT NULL,
    source_file TEXT NOT NULL,
    source_record_index INTEGER NOT NULL,
    raw_json TEXT NOT NULL,
    quality_flags_json TEXT NOT NULL,
    label TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_user ON events(user);
CREATE INDEX IF NOT EXISTS idx_events_src ON events(src_ip);
CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    data_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS anomaly_assessments (
    assessment_id TEXT PRIMARY KEY,
    entity TEXT NOT NULL,
    window_start TEXT NOT NULL,
    is_anomalous INTEGER NOT NULL,
    anomaly_score REAL NOT NULL,
    data_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    review_state TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    data_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS investigations (
    investigation_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    data_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reviews (
    review_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    data_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reports (
    report_id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    investigation_id TEXT,
    created_at TEXT NOT NULL,
    data_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pipeline_runs (
    run_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    data_json TEXT NOT NULL
);
"""

EVENT_COLUMNS = [
    "event_id", "timestamp", "event_category", "event_type", "outcome", "user", "src_ip",
    "dst_ip", "src_port", "dst_port", "host", "protocol", "auth_method", "message",
    "batch_id", "source_file", "source_record_index",
]


class Repository:
    def __init__(self, db_path: str | Path):
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    # ------------------------------------------------------------------ events
    def existing_event_ids(self, ids: list[str]) -> set[str]:
        found: set[str] = set()
        with self.connect() as conn:
            for i in range(0, len(ids), 500):
                chunk = ids[i : i + 500]
                q = f"SELECT event_id FROM events WHERE event_id IN ({','.join('?' * len(chunk))})"
                found.update(r[0] for r in conn.execute(q, chunk))
        return found

    def insert_events(self, events: list[NormalizedEvent]) -> int:
        rows = [
            (
                e.event_id, to_iso(e.timestamp), e.event_category, e.event_type, e.outcome, e.user,
                e.src_ip, e.dst_ip, e.src_port, e.dst_port, e.host, e.protocol, e.auth_method,
                e.message, e.batch_id, e.source_file, e.source_record_index, dumps(e.raw),
                dumps(e.quality_flags), e.label,
            )
            for e in events
        ]
        with self.connect() as conn:
            cur = conn.executemany(
                "INSERT OR IGNORE INTO events VALUES (" + ",".join("?" * 20) + ")", rows
            )
            return cur.rowcount

    @staticmethod
    def _row_to_event(r: sqlite3.Row) -> NormalizedEvent:
        d = {k: r[k] for k in EVENT_COLUMNS}
        d["timestamp"] = parse_iso(d["timestamp"])
        d["raw"] = json.loads(r["raw_json"])
        d["quality_flags"] = json.loads(r["quality_flags_json"])
        d["label"] = r["label"]
        return NormalizedEvent(**d)

    def get_event(self, event_id: str) -> NormalizedEvent | None:
        with self.connect() as conn:
            r = conn.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone()
        return self._row_to_event(r) if r else None

    def get_events_by_ids(self, ids: list[str]) -> list[NormalizedEvent]:
        out: list[NormalizedEvent] = []
        with self.connect() as conn:
            for i in range(0, len(ids), 500):
                chunk = ids[i : i + 500]
                q = f"SELECT * FROM events WHERE event_id IN ({','.join('?' * len(chunk))})"
                out.extend(self._row_to_event(r) for r in conn.execute(q, chunk))
        out.sort(key=lambda e: (e.timestamp, e.event_id))
        return out

    def list_events(
        self,
        *,
        user: str | None = None,
        src_ip: str | None = None,
        category: str | None = None,
        outcome: str | None = None,
        batch_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[NormalizedEvent], int]:
        where, params = [], []
        for col, val in (("user", user), ("src_ip", src_ip), ("event_category", category),
                         ("outcome", outcome), ("batch_id", batch_id)):
            if val is not None:
                where.append(f"{col}=?")
                params.append(val)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        with self.connect() as conn:
            total = conn.execute(f"SELECT COUNT(*) FROM events{clause}", params).fetchone()[0]
            rows = conn.execute(
                f"SELECT * FROM events{clause} ORDER BY timestamp, event_id LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        return [self._row_to_event(r) for r in rows], total

    def all_events_frame(self):
        """All events as a pandas DataFrame (used by detection / ML / correlation)."""
        import pandas as pd

        with self.connect() as conn:
            df = pd.read_sql_query(
                "SELECT event_id, timestamp, event_category, event_type, outcome, user, src_ip, "
                "dst_ip, src_port, dst_port, host, protocol, auth_method, label FROM events", conn
            )
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, format="ISO8601")
        return df.sort_values(["timestamp", "event_id"]).reset_index(drop=True)

    def count(self, table: str) -> int:
        assert table in {"events", "alerts", "anomaly_assessments", "incidents", "investigations",
                         "reports", "ingestion_batches", "reviews"}
        with self.connect() as conn:
            return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]

    # ------------------------------------------------------------- ingestion
    def save_ingestion(self, s: IngestionSummary) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO ingestion_batches VALUES (?,?,?,?,?)",
                (s.batch_id, s.source_file, s.file_sha256, s.model_dump_json(), to_iso(s.ingested_at)),
            )

    def list_ingestions(self) -> list[IngestionSummary]:
        with self.connect() as conn:
            rows = conn.execute("SELECT summary_json FROM ingestion_batches ORDER BY ingested_at DESC").fetchall()
        return [IngestionSummary.model_validate_json(r[0]) for r in rows]

    # ---------------------------------------------------------------- alerts
    def replace_alerts(self, alerts: list[Alert]) -> None:
        """Detection is recomputed over all events; alert IDs are deterministic."""
        with self.connect() as conn:
            conn.execute("DELETE FROM alerts")
            conn.executemany(
                "INSERT OR REPLACE INTO alerts VALUES (?,?,?,?,?,?)",
                [(a.alert_id, a.rule_id, a.severity, to_iso(a.first_seen), to_iso(a.last_seen),
                  a.model_dump_json()) for a in alerts],
            )

    def list_alerts(self, *, severity: str | None = None, rule_id: str | None = None) -> list[Alert]:
        where, params = [], []
        if severity:
            where.append("severity=?"); params.append(severity)
        if rule_id:
            where.append("rule_id=?"); params.append(rule_id)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        with self.connect() as conn:
            rows = conn.execute(f"SELECT data_json FROM alerts{clause} ORDER BY first_seen", params).fetchall()
        return [Alert.model_validate_json(r[0]) for r in rows]

    def get_alerts(self, ids: list[str]) -> list[Alert]:
        if not ids:
            return []
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT data_json FROM alerts WHERE alert_id IN ({','.join('?' * len(ids))}) ORDER BY first_seen",
                ids,
            ).fetchall()
        return [Alert.model_validate_json(r[0]) for r in rows]

    # ------------------------------------------------------------- anomalies
    def replace_assessments(self, items: list[AnomalyAssessment]) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM anomaly_assessments")
            conn.executemany(
                "INSERT OR REPLACE INTO anomaly_assessments VALUES (?,?,?,?,?,?)",
                [(a.assessment_id, a.entity, to_iso(a.window_start), int(a.is_anomalous),
                  a.anomaly_score, a.model_dump_json()) for a in items],
            )

    def list_assessments(self, *, anomalous_only: bool = False, limit: int = 1000) -> list[AnomalyAssessment]:
        clause = " WHERE is_anomalous=1" if anomalous_only else ""
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT data_json FROM anomaly_assessments{clause} ORDER BY anomaly_score DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [AnomalyAssessment.model_validate_json(r[0]) for r in rows]

    def get_assessments(self, ids: list[str]) -> list[AnomalyAssessment]:
        if not ids:
            return []
        with self.connect() as conn:
            rows = conn.execute(
                f"SELECT data_json FROM anomaly_assessments WHERE assessment_id IN ({','.join('?' * len(ids))})",
                ids,
            ).fetchall()
        return [AnomalyAssessment.model_validate_json(r[0]) for r in rows]

    # ------------------------------------------------------------- incidents
    def get_incident(self, incident_id: str) -> Incident | None:
        with self.connect() as conn:
            r = conn.execute("SELECT data_json FROM incidents WHERE incident_id=?", (incident_id,)).fetchone()
        return Incident.model_validate_json(r[0]) if r else None

    def list_incidents(self, *, include_superseded: bool = False) -> list[Incident]:
        clause = "" if include_superseded else " WHERE status != 'superseded'"
        with self.connect() as conn:
            rows = conn.execute(f"SELECT data_json FROM incidents{clause} ORDER BY first_seen").fetchall()
        return [Incident.model_validate_json(r[0]) for r in rows]

    def upsert_incidents(self, incidents: list[Incident]) -> dict[str, int]:
        """Insert new incidents, keep analyst status/review of existing IDs, and mark
        incidents that are no longer produced by correlation as superseded (if they were
        reviewed or investigated) or delete them (if untouched)."""
        new_ids = {i.incident_id for i in incidents}
        stats = {"created": 0, "updated": 0, "superseded": 0, "removed": 0}
        with self.connect() as conn:
            existing = {
                r[0]: Incident.model_validate_json(r[1])
                for r in conn.execute("SELECT incident_id, data_json FROM incidents")
            }
            touched = {r[0] for r in conn.execute(
                "SELECT incident_id FROM investigations UNION SELECT incident_id FROM reviews")}
            for inc in incidents:
                old = existing.get(inc.incident_id)
                if old:
                    inc.status = old.status if old.status != "superseded" else "open"
                    inc.review_state = old.review_state
                    inc.created_at = old.created_at
                    stats["updated"] += 1
                else:
                    stats["created"] += 1
                conn.execute(
                    "INSERT OR REPLACE INTO incidents VALUES (?,?,?,?,?,?)",
                    (inc.incident_id, inc.severity, inc.status, inc.review_state,
                     to_iso(inc.first_seen), inc.model_dump_json()),
                )
            for iid, old in existing.items():
                if iid in new_ids:
                    continue
                if iid in touched:
                    if old.status != "superseded":
                        old.status = "superseded"
                        old.updated_at = utcnow()
                        conn.execute(
                            "UPDATE incidents SET status=?, data_json=? WHERE incident_id=?",
                            ("superseded", old.model_dump_json(), iid),
                        )
                        stats["superseded"] += 1
                else:
                    conn.execute("DELETE FROM incidents WHERE incident_id=?", (iid,))
                    stats["removed"] += 1
        return stats

    def update_incident(self, inc: Incident) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE incidents SET severity=?, status=?, review_state=?, data_json=? WHERE incident_id=?",
                (inc.severity, inc.status, inc.review_state, inc.model_dump_json(), inc.incident_id),
            )

    # --------------------------------------------------------- investigations
    def save_investigation(self, inv: Investigation) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO investigations VALUES (?,?,?,?)",
                (inv.investigation_id, inv.incident_id, to_iso(inv.created_at), inv.model_dump_json()),
            )

    def get_investigation(self, investigation_id: str) -> Investigation | None:
        with self.connect() as conn:
            r = conn.execute("SELECT data_json FROM investigations WHERE investigation_id=?",
                             (investigation_id,)).fetchone()
        return Investigation.model_validate_json(r[0]) if r else None

    def list_investigations(self, incident_id: str | None = None) -> list[Investigation]:
        q, p = "SELECT data_json FROM investigations", []
        if incident_id:
            q += " WHERE incident_id=?"; p.append(incident_id)
        with self.connect() as conn:
            rows = conn.execute(q + " ORDER BY created_at DESC", p).fetchall()
        return [Investigation.model_validate_json(r[0]) for r in rows]

    # ---------------------------------------------------------------- reviews
    def save_review(self, rec: ReviewRecord) -> None:
        with self.connect() as conn:
            conn.execute("INSERT INTO reviews VALUES (?,?,?,?)",
                         (rec.review_id, rec.incident_id, to_iso(rec.created_at), rec.model_dump_json()))

    def list_reviews(self, incident_id: str) -> list[ReviewRecord]:
        with self.connect() as conn:
            rows = conn.execute("SELECT data_json FROM reviews WHERE incident_id=? ORDER BY created_at",
                                (incident_id,)).fetchall()
        return [ReviewRecord.model_validate_json(r[0]) for r in rows]

    # ---------------------------------------------------------------- reports
    def save_report(self, report: dict[str, Any]) -> None:
        with self.connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO reports VALUES (?,?,?,?,?)",
                (report["report_id"], report["incident_id"], report.get("investigation_id"),
                 report["generated_at"], dumps(report)),
            )

    def get_report(self, report_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            r = conn.execute("SELECT data_json FROM reports WHERE report_id=?", (report_id,)).fetchone()
        return json.loads(r[0]) if r else None

    def list_reports(self, incident_id: str | None = None) -> list[dict[str, Any]]:
        q, p = "SELECT report_id, incident_id, investigation_id, created_at FROM reports", []
        if incident_id:
            q += " WHERE incident_id=?"; p.append(incident_id)
        with self.connect() as conn:
            rows = conn.execute(q + " ORDER BY created_at DESC", p).fetchall()
        return [dict(r) for r in rows]

    # ----------------------------------------------------------- pipeline log
    def save_pipeline_run(self, run_id: str, data: dict[str, Any]) -> None:
        with self.connect() as conn:
            conn.execute("INSERT OR REPLACE INTO pipeline_runs VALUES (?,?,?)",
                         (run_id, to_iso(utcnow()), dumps(data)))

    def last_pipeline_run(self) -> dict[str, Any] | None:
        with self.connect() as conn:
            r = conn.execute("SELECT data_json FROM pipeline_runs ORDER BY created_at DESC LIMIT 1").fetchone()
        return json.loads(r[0]) if r else None

"""CSV / JSON / JSON Lines parsers. Return a list of raw records (dicts) plus
record-level parse errors. Parsing never executes or evaluates record content."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from app.ingestion.validation import UploadValidationError

csv.field_size_limit(1_000_000)
MAX_JSON_DEPTH = 32


def _record_problem(item: Any) -> str | None:
    """Reason to reject a decoded JSON record, or None. Iterative, so hostile nesting cannot exhaust the stack."""
    if not isinstance(item, dict):
        return f"record_not_an_object ({type(item).__name__})"
    level: list[Any] = [item]
    for _ in range(MAX_JSON_DEPTH):
        level = [c for x in level for c in (x.values() if isinstance(x, dict) else x) if isinstance(c, (dict, list))]
        if not level:
            break
    else:
        return f"nested_too_deeply: more than {MAX_JSON_DEPTH} levels"
    try:
        json.dumps(item, ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError:
        return "invalid_unicode"  # e.g. an unpaired surrogate escape, which cannot be stored
    return None


def flatten(record: dict[str, Any], prefix: str = "", out: dict[str, Any] | None = None) -> dict[str, Any]:
    """Flatten nested dicts using dotted keys (lists are kept as JSON strings)."""
    out = {} if out is None else out
    for k, v in record.items():
        key = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            flatten(v, key, out)
        elif isinstance(v, list):
            out[key] = json.dumps(v, ensure_ascii=False)
        else:
            out[key] = v
    return out


def parse_csv(text: str, max_records: int) -> tuple[list[dict[str, Any]], list[tuple[int, str]]]:
    reader = csv.reader(io.StringIO(text))
    try:
        header = next(reader)
    except StopIteration as exc:
        raise UploadValidationError("CSV file has no header row") from exc
    header = [h.strip() for h in header]
    if not any(header) or len(set(header)) != len(header):
        raise UploadValidationError("CSV header is empty or contains duplicate column names")
    records: list[dict[str, Any]] = []
    errors: list[tuple[int, str]] = []
    for idx, row in enumerate(reader):
        if idx >= max_records:
            raise UploadValidationError(f"File exceeds the maximum of {max_records} records", status_code=413)
        if not row or all(not c.strip() for c in row):
            errors.append((idx, "empty_row"))
            records.append({})
            continue
        if len(row) != len(header):
            errors.append((idx, f"column_count_mismatch: expected {len(header)}, got {len(row)}"))
            records.append({})
            continue
        records.append({h: (v if v != "" else None) for h, v in zip(header, row)})
    return records, errors


def parse_json(text: str, max_records: int) -> tuple[list[dict[str, Any]], list[tuple[int, str]]]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        # Possibly JSON Lines with a .json extension
        if "\n" in text.strip():
            return parse_jsonl(text, max_records)
        raise UploadValidationError(f"Invalid JSON: {exc.msg} at line {exc.lineno}") from exc
    except RecursionError as exc:
        raise UploadValidationError("Invalid JSON: nested too deeply") from exc
    if isinstance(data, dict):
        for key in ("events", "records", "logs", "data", "items"):
            if isinstance(data.get(key), list):
                data = data[key]
                break
        else:
            data = [data]
    if not isinstance(data, list):
        raise UploadValidationError("JSON must be an array of objects or an object with an 'events' array")
    if len(data) > max_records:
        raise UploadValidationError(f"File exceeds the maximum of {max_records} records", status_code=413)
    records, errors = [], []
    for idx, item in enumerate(data):
        problem = _record_problem(item)
        if problem:
            errors.append((idx, problem))
        records.append({} if problem else item)
    return records, errors


def parse_jsonl(text: str, max_records: int) -> tuple[list[dict[str, Any]], list[tuple[int, str]]]:
    records, errors = [], []
    idx = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        if idx >= max_records:
            raise UploadValidationError(f"File exceeds the maximum of {max_records} records", status_code=413)
        try:
            item = json.loads(line)
            problem = _record_problem(item)
        except json.JSONDecodeError as exc:
            problem = f"invalid_json_line: {exc.msg}"
        except RecursionError:
            problem = "invalid_json_line: nested too deeply"
        if problem:
            errors.append((idx, problem))
        records.append({} if problem else item)
        idx += 1
    return records, errors


def parse(text: str, fmt: str, max_records: int):
    if fmt == "csv":
        return parse_csv(text, max_records)
    if fmt == "jsonl":
        return parse_jsonl(text, max_records)
    return parse_json(text, max_records)

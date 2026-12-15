"""Small shared helpers: stable hashing, time handling, JSON."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Iterable


def stable_hash(*parts: Any, length: int = 20) -> str:
    """Deterministic SHA-256 based identifier fragment."""
    payload = json.dumps(parts, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:length]


def make_id(prefix: str, *parts: Any, length: int = 16) -> str:
    return f"{prefix}_{stable_hash(*parts, length=length)}"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def to_iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    v = value.replace("Z", "+00:00")
    dt = datetime.fromisoformat(v)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def dumps(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, default=str, ensure_ascii=False)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def unique(seq: Iterable[Any]) -> list[Any]:
    seen: set = set()
    out = []
    for x in seq:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def escape_markdown(value: Any) -> Any:
    """Escape Markdown that could turn untrusted text into links, images, HTML or table cells.

    Log fields such as usernames are attacker-controlled. Without this, a name like
    ``![x](http://host/p.png)`` makes the analyst's viewer request a remote image.
    Containers are escaped recursively; non-string values are returned unchanged.
    """
    if isinstance(value, str):
        return re.sub(r"([\\\[\]<|])", r"\\\1", value)
    if isinstance(value, dict):
        return {k: escape_markdown(v) for k, v in value.items()}
    if isinstance(value, list):
        return [escape_markdown(v) for v in value]
    return value

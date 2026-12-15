"""Upload validation: file name, extension, size and encoding checks."""

from __future__ import annotations

import os
import re

ALLOWED_EXTENSIONS = {".csv": "csv", ".json": "json", ".jsonl": "jsonl", ".ndjson": "jsonl"}
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


class UploadValidationError(ValueError):
    """Raised when an uploaded file is rejected before parsing."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


def sanitize_filename(name: str | None) -> str:
    """Strip any directory components and unsafe characters (prevents path traversal)."""
    if not name:
        raise UploadValidationError("Missing file name")
    base = os.path.basename(name.replace("\\", "/"))
    base = _SAFE_NAME.sub("_", base).lstrip(".")
    if not base or base in {".", ".."}:
        raise UploadValidationError("Invalid file name")
    return base[:200]


def detect_format(filename: str) -> str:
    ext = os.path.splitext(filename.lower())[1]
    if ext not in ALLOWED_EXTENSIONS:
        raise UploadValidationError(
            f"Unsupported file type '{ext or '(none)'}'. Supported: {', '.join(sorted(ALLOWED_EXTENSIONS))}",
            status_code=415,
        )
    return ALLOWED_EXTENSIONS[ext]


def check_size(size_bytes: int, max_mb: float) -> None:
    if size_bytes == 0:
        raise UploadValidationError("Uploaded file is empty")
    if size_bytes > max_mb * 1024 * 1024:
        raise UploadValidationError(
            f"File too large: {size_bytes / 1024 / 1024:.2f} MB exceeds limit of {max_mb} MB", status_code=413
        )


def decode_text(data: bytes) -> str:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise UploadValidationError(f"File is not valid UTF-8 text: {exc}") from exc
    if "\x00" in text:
        raise UploadValidationError("File contains NUL bytes; binary files are not accepted")
    return text
